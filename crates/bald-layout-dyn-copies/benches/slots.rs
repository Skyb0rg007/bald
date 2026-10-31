mod reference;
use bald_dynamic::SharedObject;
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS, STT_OBJECT};
use bald_input_name::NameHashContext;
use bald_input_storage::LinkStorage;
use bald_input_types::{DsoId, DynamicSymbolId, GlobalId};
use bald_layout_dyn_copies::allocate;
use bald_layout_script_types::OutSecs;
use bald_layout_types::{CopyAlias, CopyRelocation, CopyRelocationId, DynStringOffset};
use bald_resolve_types::{Definition, DynamicSource, Global, RejectedSymbols, Resolution};
use rustc_hash::{FxHashMap, FxHashSet};
use std::{hint::black_box, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn fingerprint(copies: &[CopyRelocation], aliases: &[CopyAlias], outsecs: &OutSecs) -> u64 {
    let mut hash = 0u64;
    let mut add = |value| {
        hash = hash.wrapping_mul(31).wrapping_add(value);
    };
    for c in copies {
        add(u64::from(c.global.get()));
        add(c.address);
        add(u64::from(c.duplicate));
        add(u64::from(c.readonly));
    }
    for a in aliases {
        add(a.copy.index() as u64);
        add(a.size);
        add(u64::from(a.copy_record));
    }
    for s in &outsecs.secs {
        for &byte in s.name.iter() {
            add(u64::from(byte));
        }
        add(s.size);
        add(s.align);
        add(s.flags);
        add(u64::from(s.sh_type));
    }
    hash
}

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("256-none");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let (count, shape) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let data =
        std::fs::read(std::env::var("BALD_COPY_PROVIDER").expect("set provider DSO path")).unwrap();
    let storage = LinkStorage::new_one_shot();
    let provider = SharedObject::parse(
        &storage,
        "provider.so".to_string(),
        "provider.so",
        &data,
        false,
    )
    .unwrap();
    let dsos = [provider];
    let paired = matches!(shape, "paired" | "nonleading" | "displaced");
    let names: Vec<_> = (0..count)
        .map(|i| {
            format!(
                "{}_{:04x}",
                if shape == "missing" {
                    "absent"
                } else if paired && i % 2 == 1 {
                    "small"
                } else {
                    "data"
                },
                if paired { i / 2 } else { i }
            )
            .into_bytes()
        })
        .collect();
    let keys = NameHashContext::default();
    keys.install(&[0; bald_input_name::NH_KEY_WORDS]);
    let globals = names
        .iter()
        .map(|name| {
            let mut global = Global::undefined(name);
            global.def = Definition::Dynamic {
                source: DynamicSource::provider(DsoId::from_u32(0)),
                sym_type: STT_OBJECT,
                size: dsos[0]
                    .defs
                    .get(name.as_slice())
                    .map_or(8, |symbol| symbol.size),
                weak: false,
            };
            global
        })
        .collect();
    let resolution = Resolution {
        lld_symbol_ranks: Vec::new(),
        name_hash_keys: keys.keys(),
        globals,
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
        original_script_defs: FxHashMap::default(),
        undefined_assigned: Vec::new(),
        script_sections: None,
        cross_ref_sections: None,
        lazy_definitions: Vec::new(),
    };
    let mut copies: Vec<_> = (0..count)
        .map(|i| CopyRelocation {
            global: GlobalId::from_usize_unchecked(i),
            duplicate: false,
            readonly: false,
            weak: false,
            address: 0,
        })
        .collect();
    let mut aliases = Vec::new();
    if shape != "none" && shape != "missing" {
        for i in 0..count {
            if shape == "paired" && i % 2 == 1 {
                continue;
            }
            let index = if shape == "invalid" { count + 1 + i } else { i };
            aliases.push(CopyAlias {
                name: DynStringOffset::from_usize_unchecked(i * 2),
                copy: CopyRelocationId::from_usize_unchecked(index),
                index: DynamicSymbolId::from_usize_unchecked(i + 1),
                sym_type: STT_OBJECT,
                weak: false,
                copy_record: false,
                size: if shape == "small" {
                    2
                } else if shape == "nonleading" && i % 2 == 1 {
                    32
                } else {
                    16
                },
            });
        }
    }
    let displaced: FxHashSet<_> = (0..count)
        .filter(|i| shape == "displaced" && i % 3 == 0)
        .map(GlobalId::from_usize_unchecked)
        .collect();
    let mut outsecs = OutSecs::default();
    let bss = outsecs.get_sec(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    let relro = outsecs.get_sec(b".data.rel.ro", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    outsecs.secs[bss].size = 3;
    outsecs.secs[relro].size = 5;
    let mut expected_copies = copies.clone();
    let mut expected_aliases = aliases.clone();
    let mut expected_sections = outsecs.clone();
    let effective = FxHashMap::default();
    reference::allocate(
        &mut expected_copies,
        &displaced,
        &mut expected_aliases,
        &dsos,
        &resolution,
        &mut expected_sections,
        &effective,
    )
    .unwrap();
    allocate(
        (&mut copies, &mut aliases),
        &displaced,
        &dsos,
        &resolution,
        &mut outsecs,
        &effective,
        (true, false),
    )
    .unwrap();
    assert_eq!(copies, expected_copies);
    assert_eq!(aliases, expected_aliases);
    assert_eq!(outsecs.by_name, expected_sections.by_name);
    let identity = fingerprint(&copies, &aliases, &outsecs);
    assert_eq!(
        identity,
        fingerprint(&expected_copies, &expected_aliases, &expected_sections)
    );
    let start = Instant::now();
    for _ in 0..iterations {
        outsecs.secs[bss].size = 3;
        outsecs.secs[relro].size = 5;
        allocate(
            (black_box(&mut copies), black_box(&mut aliases)),
            black_box(&displaced),
            black_box(&dsos),
            black_box(&resolution),
            black_box(&mut outsecs),
            black_box(&effective),
            black_box((true, false)),
        )
        .unwrap();
    }
    let ns = start.elapsed().as_nanos();
    assert_eq!(fingerprint(&copies, &aliases, &outsecs), identity);
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"copies\":{},\"aliases\":{},\"fingerprint\":{identity}}}",
        copies.len(),
        aliases.len()
    );
}
