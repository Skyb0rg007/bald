//! Whole-state encoding; fixtures and decoded reference checks are untimed.
use bald_macho_incr_slots_state::objc_slots::ObjcSlot;
use bald_macho_incr_state::{
    AtomState, GlobalState, ImportState, IncrState, ObjectState, SectionState, StateView,
};
use std::{hint::black_box, time::Instant};
fn fixture(count: usize, width: usize, mode: &str) -> IncrState {
    let definition_mode = mode.ends_with("defs");
    let pool = if definition_mode {
        count * width
    } else {
        count.min(256)
    };
    let copy_mode = mode.ends_with("copies");
    let globals = (0..pool)
        .rev()
        .map(|i| GlobalState {
            name: format!("_global_{i:06}"),
            addr: 0x1000 + i as u64 * 16,
            definer: bald_id::NonMaxU32::new(if definition_mode {
                match mode {
                    "linkerdefs" => u32::MAX,
                    "mixeddefs" if i % 3 == 0 => u32::MAX,
                    "mixeddefs" if i % 3 == 1 => count as u32 + 7,
                    "sparsedefs" => (i % count.min(8)) as u32,
                    "skewdefs" if i % 4 != 0 => 0,
                    _ => ((i * 7) % count) as u32,
                }
            } else {
                (i % count) as u32
            }),
            flags: if definition_mode { 0 } else { (i % 4) as u8 },
        })
        .collect();
    let imports = (0..if definition_mode { 0 } else { pool })
        .rev()
        .map(|i| {
            let selector = mode == "selector" && i % 3 == 0;
            let stub = 0x8000 + i as u64 * 16;
            ImportState {
                name: format!("_import_{i:06}"),
                ordinal: 1 + (i % 3) as i64,
                weak: i % 2 == 0,
                stub,
                got: stub + 8,
                tlv: 0,
                objc_stub: if selector { stub } else { 0 },
                objc: selector.then_some(ObjcSlot {
                    stub,
                    selref: stub + 0x8000,
                    string: stub + 0x18000,
                    span: 16,
                    users: 1,
                }),
            }
        })
        .collect();
    let objects = (0..count)
        .map(|i| {
            let refs: Vec<_> = (0..if copy_mode || definition_mode {
                0
            } else {
                width
            })
                .map(|j| {
                    let n = (i * 7 + j * 17) % pool;
                    let kind = match mode {
                        "global" => "global",
                        "import" | "selector" | "weak" => "import",
                        "mixed" => ["global", "import", "absent"][j % 3],
                        _ => "absent",
                    };
                    format!("_{kind}_{n:06}")
                })
                .collect();
            let mut weak_refs: Vec<_> = refs
                .iter()
                .enumerate()
                .filter(|(j, _)| (i + j) % 3 == 0 || mode == "weak")
                .map(|(_, name)| name.clone())
                .collect();
            weak_refs.sort_unstable();
            weak_refs.dedup();
            ObjectState {
                name: format!("lib.a(object-{i:06}.o)"),
                commons: i as u64,
                atoms: vec![AtomState {
                    key: i as u64,
                    addr: 0x1000 + i as u64 * 16,
                    size: 8,
                    slot: 16,
                    out_sec: 0,
                    section_attrs: 0x8000_0400,
                    pinned: i % 2 == 0,
                    shared: false,
                }],
                refs,
                weak_refs,
                weak_copies: if definition_mode {
                    Vec::new()
                } else if copy_mode {
                    (0..width)
                        .map(|j| {
                            let known = mode == "copies" || mode == "mixedcopies" && j % 2 == 0;
                            let kind = if known { "global" } else { "absent" };
                            (
                                format!("_{kind}_{:06}", (i * 7 + j * 17) % pool),
                                (i + j) % 3 == 0,
                            )
                        })
                        .collect()
                } else {
                    vec![(format!("_global_{:06}", i % pool), i % 2 == 0)]
                },
                selector_refs: Default::default(),
            }
        })
        .collect();
    IncrState {
        optional_dylibs: vec![1, 3],
        uuid: [7; 16],
        strings_used: 123,
        object_bytes: count as u64 * 4096,
        has_weak_dylib_exports: true,
        sections: vec![SectionState {
            segname: "__TEXT".into(),
            sectname: "__text".into(),
            flags: 0x8000_0400,
            align_pow2: 4,
            addr: 0x1000,
            offset: 0x1000,
            size: count as u64 * 16,
            cursor: count as u64 * 16,
        }],
        globals,
        imports,
        local_got: Vec::new(),
        local_symbol_slots: Default::default(),
        objects,
    }
}
fn checksum(bytes: &[u8]) -> u128 {
    u128::from_le_bytes(bytes[bytes.len() - 16..].try_into().unwrap())
}
pub fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let count = parts[0].parse().unwrap();
    let width = parts[1].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let state = fixture(count, width, parts[2]);
    let expected = state.encode();
    let view = StateView::parse(&expected).unwrap();
    assert_eq!(view.object_count(), count);
    {
        let mut globals: Vec<_> = state.globals.iter().collect();
        globals.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let mut defines = vec![Vec::new(); count];
        for (index, global) in globals.iter().enumerate() {
            assert_eq!(view.global_at(index).definer, global.definer);
            if let Some(row) = global.definer.and_then(|d| defines.get_mut(d.index())) {
                row.push(index);
            }
        }
        for (i, expected) in defines.iter().enumerate() {
            assert_eq!(view.defines(i).collect::<Vec<_>>(), *expected);
        }
    }
    let mut copy_counts = vec![(0u32, 0u32); view.global_count()];
    for (i, object) in state.objects.iter().enumerate() {
        assert_eq!(view.object_name(i), object.name);
        let globals: Vec<_> = object
            .refs
            .iter()
            .filter_map(|n| view.global_index(n))
            .collect();
        let imports: Vec<_> = object
            .refs
            .iter()
            .filter_map(|name| {
                let index = view.import_index(name)?;
                (view.import_at(index).objc_stub == 0)
                    .then(|| (index, object.weak_refs.binary_search(name).is_ok()))
            })
            .collect();
        assert_eq!(view.refs(i).collect::<Vec<_>>(), globals);
        assert_eq!(view.import_ref_strengths(i).collect::<Vec<_>>(), imports);
        let copies: Vec<_> = object
            .weak_copies
            .iter()
            .filter_map(|(name, hidden)| {
                let index = view.global_index(name)?;
                copy_counts[index].0 += 1;
                copy_counts[index].1 += u32::from(!hidden);
                Some((index, *hidden))
            })
            .collect();
        assert_eq!(view.weak_copies(i).collect::<Vec<_>>(), copies);
    }
    for (index, counts) in copy_counts.into_iter().enumerate() {
        assert_eq!(view.weak_copy_counts(index), counts);
    }
    let fingerprint = checksum(&expected);
    let length = expected.len();
    let begin = Instant::now();
    for _ in 0..iterations {
        black_box(black_box(&state).encode());
    }
    let ns = begin.elapsed().as_nanos();
    assert_eq!(state.encode(), expected);
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"fingerprint\":{fingerprint},\"length\":{length}}}"
    );
}
