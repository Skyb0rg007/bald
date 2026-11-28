use bald_binary_read::endian::{ByteOrder, Le};
use bald_pe_coff_symtab::{Inputs, append};
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::{Def, OutSec};
use bald_pe_write_types::OutputSectionId;
use rustc_hash::FxHashMap;
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("mixed-32-4096");
    let iterations: usize = args.get(2).map(|arg| arg.parse().unwrap()).unwrap_or(10);
    let fields: Vec<_> = case.split('-').collect();
    let shape = fields[0];
    let length: usize = fields[1].parse().unwrap();
    let count: usize = fields[2].parse().unwrap();
    rayon::ThreadPoolBuilder::new().num_threads(1).build_global().unwrap();
    let names: Vec<_> = (0..count)
        .map(|i| {
            let mut name = format!("S{:07x}", i.wrapping_mul(4051) % count).into_bytes();
            name.resize(length, b'x');
            name
        })
        .collect();
    let id = OutputSectionId::from_usize_unchecked(0);
    let mut groups = vec![Vec::new()];
    let mut absolutes = FxHashMap::default();
    let mut thunks = FxHashMap::<bstr::BString, u64>::default();
    let mut slots = FxHashMap::<bstr::BString, u64>::default();
    for (i, name) in names.iter().enumerate() {
        let kind = match shape {
            "synthetic" => 0,
            "absolute" | "referenced" | "retained" | "disabled" => 1,
            "thunks" => 2,
            "slots" => 3,
            "mixed" => i % 4,
            "overlap" => 4,
            _ => panic!("unknown shape"),
        };
        let rva = 0x1000 + i as u64;
        match kind {
            0 => groups[0].push((name.as_slice(), Def::synthetic(rva, id))),
            1 => {
                absolutes.insert(name.as_slice(), rva);
            }
            2 => {
                thunks.insert(bstr::BString::from(name.clone()), rva);
            }
            3 => {
                slots.insert(bstr::BString::from(name.clone()), rva);
            }
            4 => {
                absolutes.insert(name.as_slice(), rva);
                thunks.insert(bstr::BString::from(name.clone()), rva);
            }
            _ => unreachable!(),
        }
    }
    let definitions = NameMap::from_groups(&groups, |_, _| {});
    let sections = [OutSec {
        name: b".text".to_vec(),
        chars: 0x60000020,
        align: 16,
        size: count.max(1) as u64,
        rva: 0x1000,
        file_off: 0x200,
        has_raw: true,
        initialized_size: None,
    }];
    // A fourth field selects a retain percentage for any source distribution.
    let retained = fields.get(3).map(|s| s.parse::<usize>().unwrap());
    assert!(retained.is_none_or(|percent| percent <= 100));
    let retain: Vec<_> = names
        .iter()
        .enumerate()
        .filter(|(i, _)| match retained {
            Some(percent) => i * 100 / count < percent,
            None => i % 2 == 0,
        })
        .map(|(i, name)| {
            if shape == "slots" || shape == "mixed" && i % 4 == 3 {
                [b"__imp_".as_slice(), name.as_slice()].concat()
            } else {
                name.clone()
            }
        })
        .collect();
    let inputs = Inputs {
        objects: &[],
        placements: &[],
        outsecs: &sections,
        order: &[id],
        section_numbers: &[1],
        local_rvas: &[],
        definitions: &definitions,
        absolutes: &absolutes,
        unresolved: &rustc_hash::FxHashSet::default(),
        import_slots: &slots,
        import_thunks: &thunks,
        range_thunks: &FxHashMap::default(),
        symbols: shape != "disabled",
        tail_merge_strings: false,
        alias_publics: &[],
        referenced_only: shape == "referenced",
        discardable_long_names: false,
        warn_long_names: false,
        short_names: Some(false),
        discard_locals: false,
        retain: (shape == "retained" || retained.is_some()).then_some(retain.as_slice()),
    };
    let mut header = vec![0; 0x204];
    Le::put_at::<u32>(&mut header, 60, 0x80u32);
    let run = || {
        let mut file = header.clone();
        let mut warnings = Vec::new();
        append(&mut file, black_box(&inputs), &mut warnings);
        black_box(warnings);
        file
    };
    let file = run();
    let size = file.len();
    let fingerprint = file.iter().fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    drop(file);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"size\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
