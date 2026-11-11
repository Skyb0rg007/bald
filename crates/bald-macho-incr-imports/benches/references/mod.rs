//! Complete dynamic-lookup type validation; fixtures and proof checks untimed.
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use bald_macho_core::Arch;
use bald_macho_incr_image::image::{Dysymtab, LinkeditData, OutputImage, Symtab};
use bald_macho_incr_imports::{DylibSearch, validate_types};
use bald_macho_incr_slots::{Got, ImportSlots, LocalSlot, LocalSource, NewSlots};
use bald_macho_incr_state::{IncrState, StateView};
use rustc_hash::FxHashMap;
use std::{hint::black_box, time::Instant};

pub fn run() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("disjoint-4096-0-16");
    let iterations: usize = args.get(2).map(|a| a.parse().unwrap()).unwrap_or(1);
    let p: Vec<_> = case.split('-').collect();
    let shape = p[0];
    let count: usize = p[1].parse().unwrap();
    let slot_count: usize = p[2].parse().unwrap();
    let length: usize = p[3].parse().unwrap();
    let names: Vec<_> = (0..count)
        .map(|i| {
            let mut name = format!("_import_{i:08x}");
            name.extend(std::iter::repeat_n('x', length.saturating_sub(name.len())));
            name
        })
        .collect();
    let new: FxHashMap<String, i64> =
        names.iter().enumerate().map(|(i, n)| (n.clone(), if i % 2 == 0 { 0 } else { -2 })).collect();
    let slots: Vec<_> = (0..slot_count)
        .map(|i| {
            let name = if shape == "overlap" && count != 0 {
                names[i % count].as_bytes().to_vec()
            } else if shape == "duplicates" && count != 0 {
                names[0].as_bytes().to_vec()
            } else {
                format!("_slot_{i:08x}").into_bytes()
            };
            let got = Got { at: 0, new: true };
            if shape == "local" {
                NewSlots::Local(LocalSlot { got, target: 42, rebased: false, source: LocalSource::Name(name) })
            } else {
                NewSlots::Import(ImportSlots {
                    name,
                    ordinal: 0,
                    weak: false,
                    known: false,
                    stub: None,
                    got,
                    tlv: i % 2 == 0,
                })
            }
        })
        .collect();
    let storage = LinkStorage::new();
    let context = InputContext::new(&storage, Default::default(), false, false, None);
    let state = IncrState {
        optional_dylibs: vec![],
        uuid: [0; 16],
        strings_used: 0,
        object_bytes: 0,
        has_weak_exports: false,
        has_weak_dylib_exports: false,
        sections: vec![],
        globals: vec![],
        imports: vec![],
        local_got: vec![],
        local_symbol_slots: Default::default(),
        objects: vec![],
    }
    .encode();
    let state = StateView::parse(&state).unwrap();
    let image = OutputImage {
        head: vec![],
        arch: Arch::X86_64,
        uuid_field: 0,
        segments: vec![],
        sections: vec![],
        symtab: Symtab { command: 0, symoff: 0, nsyms: 0, stroff: 0, strsize: 0 },
        dysymtab: Dysymtab { command: 0, nlocal: 0, ndef: 0, nundef: 0, indirect_offset: 0, indirect_count: 0 },
        chained: LinkeditData::default(),
        dyld_info: None,
        exports: LinkeditData::default(),
        function_starts: LinkeditData::default(),
        data_in_code: LinkeditData::default(),
        signature: LinkeditData::default(),
        file_len: 0,
        dylibs: vec![],
    };
    let root = [];
    let search = DylibSearch::new(&root, &[], false, 1);
    // This fixture has no dylibs and no newly selected concrete providers.
    // Keep the existing zero/dynamic-lookup ordinals rather than overriding
    // them, and build the unchanged empty override table outside timing.
    let providers = FxHashMap::default();
    let run =
        || validate_types(&context, &image, &search, black_box(&slots), &state, black_box(&new), black_box(&providers));
    run().unwrap();
    let fingerprint =
        names.iter().flat_map(|n| n.bytes()).fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    for _ in 0..3 {
        black_box(run()).unwrap();
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run()).unwrap();
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"names\":{count},\"slots\":{slot_count},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
