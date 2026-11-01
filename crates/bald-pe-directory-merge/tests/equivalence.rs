mod reference;
use bald_pe_write_plan::{OutSec, Placement};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;

fn fixture(count: usize, shape: &str) -> Prepared<'static> {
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
        file_align: Default::default(),
        sect_align: Default::default(),
        arm64: Default::default(),
        i386: Default::default(),
        thunk_size: Default::default(),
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
        "chain" => vec![
            (b".pdata", b"middle"),
            (b"middle", b".rdata"),
            (b".rdata", b".text"),
        ],
        "fan" => vec![
            (b".pdata", b".text"),
            (b"middle", b".text"),
            (b".rdata", b".text"),
        ],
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

fn check(mut p: Prepared<'static>, mut expected: Prepared<'static>) {
    let a = bald_pe_directory_merge::apply(&mut p, &[]);
    let b = reference::apply(&mut expected, &[]);
    assert_eq!(a.is_ok(), b.is_ok());
    if a.is_err() {
        return;
    }
    for (a, b) in p
        .placements
        .iter()
        .flatten()
        .zip(expected.placements.iter().flatten())
    {
        assert_eq!((a.out, a.off, a.dropped), (b.out, b.off, b.dropped));
    }
    assert_eq!(p.order, expected.order);
    for (a, b) in p.outsecs.iter().zip(&expected.outsecs) {
        assert_eq!(
            (&a.name, a.size, a.align, a.chars),
            (&b.name, b.size, b.align, b.chars)
        );
    }
    for (a, b) in p.merged.iter().zip(&expected.merged) {
        assert_eq!(
            a.map(|m| (m.target, m.offset)),
            b.map(|m| (m.target, m.offset))
        );
    }
}
#[test]
fn matches_repeated_scans() {
    for shape in ["none", "missing", "single", "chain", "fan"] {
        for count in [0, 1, 7, 32, 4096] {
            check(fixture(count, shape), fixture(count, shape));
            for size in [0, 1, 15, 16, 17, u64::MAX] {
                let make = || {
                    let mut p = fixture(count, shape);
                    p.outsecs[0].size = size;
                    p
                };
                check(make(), make());
            }
        }
    }
}
#[test]
fn dropped_overflowing_and_cyclic_placements() {
    for dropped in [false, true] {
        for shape in ["single", "chain", "fan"] {
            let make = || {
                let mut p = fixture(32, shape);
                p.placements[0][0].off = u64::MAX;
                p.placements[0][0].dropped = dropped;
                p
            };
            check(make(), make());
        }
    }
    for rules in [
        vec![(b".pdata".as_slice(), b".pdata".as_slice())],
        vec![
            (b".pdata".as_slice(), b"middle".as_slice()),
            (b"middle", b".pdata"),
        ],
    ] {
        let make = || {
            let mut p = fixture(32, "none");
            p.deferred_merges = rules.clone();
            p
        };
        check(make(), make());
    }
}

#[test]
fn generated_rule_orders_and_characteristics_match() {
    let names: [&[u8]; 6] = [b".pdata", b"middle", b".rdata", b".text", b".bss", b"new"];
    let mut seed = 71539u64;
    for _ in 0..512 {
        let mut a = fixture(96, "none");
        let mut b = fixture(96, "none");
        for _ in 0..6 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let rule = (
                names[(seed >> 32) as usize % 6],
                names[(seed >> 40) as usize % 6],
            );
            a.deferred_merges.push(rule);
            b.deferred_merges.push(rule);
        }
        for (i, (left, right)) in a.outsecs.iter_mut().zip(&mut b.outsecs).enumerate() {
            let size = (seed >> (i * 8)) & 255;
            left.size = size;
            right.size = size;
            left.align = 1 << (i + 1);
            right.align = left.align;
            left.chars = if seed & (1 << i) == 0 {
                0x40000040
            } else {
                0x60000020
            };
            right.chars = left.chars;
        }
        check(a, b);
    }
}
