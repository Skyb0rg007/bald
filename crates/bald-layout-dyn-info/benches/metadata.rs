use bald_args_elf::HashStyle;
use bald_elf_types::{Arch, STT_FUNC};
use bald_input_name::NameHashContext;
use bald_input_types::GlobalId;
use bald_layout_dyn_info::{DynInfoOptions, DynInfoRequest, build_dyn_info};
use bald_layout_dyn_select::{DynamicSelection, ImportFlags, RefFlags};
use bald_layout_script_types::OutSecs;
use bald_layout_types::{DynamicMetadata, GlobalSet};
use bald_resolve_types::{Definition, DynamicSource, Global, RejectedSymbols, Resolution};
use bald_version_script::ExportNodes;
use rustc_hash::{FxHashMap, FxHashSet};
use std::{hint::black_box, time::Instant};

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn build(
    resolution: &Resolution<'_>,
    order: &[GlobalId],
    flags: &ImportFlags,
    exports: &[GlobalId],
    style: HashStyle,
) -> DynamicMetadata {
    build_dyn_info(DynInfoRequest {
        direct_sites: None,
        files: &[],
        dsos: &[],
        resolution,
        dso_name_globals: &[],
        outsecs: &mut OutSecs::default(),
        options: DynInfoOptions {
            noinhibit_exec: false,
            no_combreloc: false,
            ignore_data_address_equality: false,
            ignore_function_address_equality: false,
            script: None,
            dso_positions: &[],
            arch: Arch::X86_64,
            lld: false,
            shared: false,
            pie: false,
            export_dynamic: !exports.is_empty(),
            hash_style: style,
            soname: None,
            output_basename: "bench",
            rpath: None,
            legacy_rpath: false,
            audit: None,
            depaudit: None,
            filter: &[],
            auxiliary: &[],
            version_script: None,
            diagnostics: None,
            replay_warning: None,
        },
        import_flags: flags,
        import_order: order,
        exports: exports.to_vec(),
        export_node: ExportNodes::default(),
        explicit_ver: FxHashMap::default(),
        preemptible: GlobalSet::default(),
        selection: DynamicSelection {
            archive_order: None,
            used_dsos: FxHashSet::default(),
            dso_identities: Vec::new(),
            retained_dsos: Vec::new(),
            participating_naked: Vec::new(),
            effective_dynamic: FxHashMap::default(),
        },
        relr_provider: None,
        mark_plt: false,
    })
    .unwrap()
}

fn main() {
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap()
        .install(run);
}

fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("256-mixed");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
    let (count, shape) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let (shape, style) = if let Some(shape) = shape.strip_suffix("-sysv") {
        (shape, HashStyle::Sysv)
    } else {
        (shape, HashStyle::Gnu)
    };
    let names: Vec<_> = (0..count)
        .map(|i| format!("symbol_{i:08x}").into_bytes())
        .collect();
    let keys = NameHashContext::default();
    keys.install(&[0; bald_input_name::NH_KEY_WORDS]);
    let mut globals = Vec::new();
    let mut exports = Vec::new();
    let mut flags = FxHashMap::default();
    for (i, name) in names.iter().enumerate() {
        let id = GlobalId::from_usize_unchecked(i);
        let mut global = Global::undefined(name);
        let exported =
            (shape == "exports" || shape == "export-only") || shape == "overlap" && i % 3 == 0;
        global.def = if exported {
            exports.push(id);
            Definition::LinkerDefined
        } else {
            Definition::Dynamic {
                source: DynamicSource::UNRESOLVED,
                sym_type: STT_FUNC,
                size: 0,
                weak: false,
            }
        };
        let canonical = shape == "canonical" || shape == "mixed" && i % 2 == 0;
        flags.insert(
            id,
            RefFlags(if exported {
                RefFlags::GOT
            } else if canonical {
                RefFlags::DIRECT
            } else {
                RefFlags::PLT_CALL
            }),
        );
        globals.push(global);
    }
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
    let order: Vec<_> = (0..if shape == "export-only" { 0 } else { count })
        .map(GlobalId::from_usize_unchecked)
        .collect();
    let flags = ImportFlags::Sparse(flags);
    let output = build(&resolution, &order, &flags, &exports, style);
    let mut ordinary = Vec::new();
    let mut canonical = Vec::new();
    for &id in &order {
        if matches!(
            resolution.globals[id.index()].def,
            Definition::LinkerDefined
        ) {
            continue;
        }
        if shape == "canonical" || shape == "mixed" && id.index() % 2 == 0 {
            canonical.push(id);
        } else {
            ordinary.push(id);
        }
    }
    assert_eq!(&output.dynsyms[..ordinary.len()], ordinary);
    assert_eq!(output.gnu_hash_symoffset.index(), ordinary.len() + 1);
    if style == HashStyle::Sysv {
        let expected: Vec<_> = ordinary
            .iter()
            .chain(&canonical)
            .chain(&exports)
            .copied()
            .collect();
        assert_eq!(output.dynsyms, expected);
    }
    for (index, (&id, offset)) in output
        .dynsyms
        .iter()
        .zip(&output.dynsym_name_offs)
        .enumerate()
    {
        let tail = &output.dynstr[offset.index()..];
        let end = tail.iter().position(|&byte| byte == 0).unwrap();
        assert_eq!(&tail[..end], names[id.index()]);
        assert_eq!(output.dynsym_map.index(id).index(), index + 1);
        assert_eq!(
            output.canonical_plts.contains(&id),
            !matches!(
                resolution.globals[id.index()].def,
                Definition::LinkerDefined
            ) && (shape == "canonical" || shape == "mixed" && id.index() % 2 == 0)
        );
    }
    let mut fingerprint = 0u64;
    for &byte in &output.dynstr {
        fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(byte));
    }
    for id in &output.dynsyms {
        fingerprint = fingerprint
            .wrapping_mul(31)
            .wrapping_add(u64::from(id.get()));
    }
    let size = output.dynsyms.len();
    drop(output);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(build(
            black_box(&resolution),
            black_box(&order),
            black_box(&flags),
            black_box(&exports),
            style,
        ));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"size\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
