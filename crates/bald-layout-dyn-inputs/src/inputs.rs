use anyhow::Result;
use rustc_hash::FxHashMap;

use bald_input_types::{FileRef, GlobalId, SectionRelocationId};
use bald_layout_dyn_scan::{ScanOptions, ScanPre, scan_pre};
use bald_layout_dyn_select::RefFlags;
use bald_layout_placement::Placement;
use bald_layout_script_types::OutSecs;
use bald_layout_types::GlobalSet;
use bald_layout_types::GotTable;
use bald_layout_types::ImportKind;
use bald_layout_types::IpltTable;
use bald_resolve_types::Resolution;

pub struct DynamicInputs {
    pub exports: Vec<GlobalId>,
    pub export_node: FxHashMap<GlobalId, usize>,
    pub explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)>,
    pub preemptible: GlobalSet,
    pub global_flags: Vec<u8>,
    pub got: GotTable,
    pub iplt: IpltTable,
    pub import_flags: FxHashMap<GlobalId, RefFlags>,
    pub import_order: Vec<GlobalId>,
    pub naked_dynamic_imports: Vec<GlobalId>,
    pub abs64_sites: Vec<Vec<SectionRelocationId>>,
    /// Some file's Power10 call goes through the PLT (`ScanResult::notoc_plt`).
    pub notoc_plt: bool,
}

pub fn collect(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    outsecs: &OutSecs,
    placements: &[&mut [Placement]],
    scan_options: ScanOptions<'_>,
    pre: Option<ScanPre>,
) -> Result<DynamicInputs> {
    let pre = match pre {
        Some(pre) => pre,
        None => {
            let views: Vec<(usize, usize)> = placements
                .iter()
                .map(|placement| (placement.as_ptr() as usize, placement.len()))
                .collect();
            let flags: Vec<u64> = outsecs.secs.iter().map(|section| section.flags).collect();
            scan_pre(files, dsos, resolution, &views, &flags, scan_options, None)?
        }
    };
    let ScanPre {
        exports,
        export_node,
        explicit_ver,
        preemptible,
        global_flags,
        per_file_got,
    } = pre;

    let mut got = GotTable::new(scan_options.arch);
    // ppc64's `.TOC.` word and s390x's three psABI words head the GOT.
    got.size = scan_options.arch.got_reserved() * got.word;
    let mut iplt = IpltTable::default();
    let mut import_flags = FxHashMap::default();
    let mut import_order = Vec::new();
    let mut abs64_sites = Vec::with_capacity(files.len());
    let mut notoc_plt = false;

    for scan in per_file_got {
        abs64_sites.push(scan.absolute_sites);
        notoc_plt |= scan.notoc_plt;
        for key in scan.got {
            got.add(key);
        }
        for target in scan.ifunc_targets {
            if !iplt.try_add(target) {
                return Err(bald_error::unsupported("too many IPLT slots"));
            }
        }
        for (gidx, kind) in scan.imports {
            let flags = import_flags.entry(gidx).or_insert_with(|| {
                import_order.push(gidx);
                RefFlags::default()
            });
            match kind {
                ImportKind::Direct => flags.direct = true,
                ImportKind::Got => flags.got = true,
                ImportKind::Tls => flags.tls = true,
                ImportKind::PltCall => flags.plt_call = true,
                ImportKind::AbsRef => flags.abs_ref = true,
            }
        }
    }

    // Strong undefined symbol-table entries can retain as-needed providers
    // even when no relocation names them. Keep them separate from imports
    // carrying concrete reference flags.
    let naked_dynamic_imports = resolution
        .strong_dynamic_references
        .iter()
        .copied()
        .filter(|gidx| !import_flags.contains_key(gidx))
        .collect();

    Ok(DynamicInputs {
        exports,
        export_node,
        explicit_ver,
        preemptible,
        global_flags,
        got,
        iplt,
        import_flags,
        import_order,
        naked_dynamic_imports,
        abs64_sites,
        notoc_plt,
    })
}
