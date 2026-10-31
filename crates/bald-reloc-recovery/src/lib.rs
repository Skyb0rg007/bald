//! Cold, dispatcher-backed discovery of direct-address recovery sites.
pub mod excluded;
pub mod filter;
pub mod preflight;
use anyhow::Result;
use bald_dynamic::SharedObject;
use bald_elf_types::{SHF_ALLOC, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE};
use bald_input_relocations::RelaTables;
use bald_input_types::{FileId, GlobalId, InputSectionId, ObjectFile, SectionId};
use bald_layout_placement::{DROPPED, Placement};
use bald_layout_types::ImportKind;
use bald_reloc_recovery_records::{DirectSite, DirectSites};
use bald_reloc_scan::{ScanContext, ScanResult};
use rustc_hash::FxHashSet;

type Scanner = fn(&ScanContext<'_>, FileId, &ObjectFile<'_>, &[Placement]) -> Result<ScanResult>;

/// The ordinary demand scan remains untouched. Probe only ambiguous imported
/// direct references in the explicitly requested error-recovery route.
#[cold]
pub fn capture(
    context: &ScanContext<'_>,
    dsos: &[SharedObject<'_>],
    demands: &[ScanResult],
    placements: &[(usize, usize)],
    scan: Scanner,
) -> Result<Option<Box<DirectSites>>> {
    let resolution = context.inputs.common.resolution;
    let candidates: FxHashSet<GlobalId> = demands
        .iter()
        .flat_map(|file| &file.imports)
        .filter_map(|&(global, kind)| {
            if kind != ImportKind::Direct {
                return None;
            }
            let name = resolution.globals[global.index()].name;
            let base = &name[..name
                .iter()
                .position(|&byte| byte == b'@')
                .unwrap_or(name.len())];
            dsos.iter()
                .filter_map(|dso| dso.definition(name).or_else(|| dso.definition(base)))
                .any(|symbol| {
                    symbol.sym_type == STT_NOTYPE
                        || symbol.protected && matches!(symbol.sym_type, STT_FUNC | STT_GNU_IFUNC)
                })
                .then_some(global)
        })
        .collect();
    if candidates.is_empty() {
        return Ok(None);
    }
    let mut sites = Vec::new();
    for (file, object) in context.inputs.files.iter().enumerate() {
        if !demands[file]
            .imports
            .iter()
            .any(|(global, kind)| *kind == ImportKind::Direct && candidates.contains(global))
        {
            continue;
        }
        let (address, count) = placements[file];
        // SAFETY: this is the same live placement view as the completed scan;
        // only section out_sec is observed, as in its parallel dispatch.
        let placement = unsafe { std::slice::from_raw_parts(address as *const Placement, count) };
        for (section, header) in object.sections.iter().enumerate() {
            if header.sh_flags & SHF_ALLOC == 0 || placement[section].out_sec == DROPPED {
                continue;
            }
            for (index, relocation) in object.relas_for(section)?.into_iter().enumerate() {
                let symbol = relocation.sym() as usize;
                if symbol < object.first_global {
                    continue;
                }
                let Some(&global) = resolution.file_globals[file].get(symbol - object.first_global)
                else {
                    continue;
                };
                if !candidates.contains(&global) {
                    continue;
                }
                let mut probe = (**object).clone();
                probe.relas = RelaTables::singleton(
                    object.storage,
                    object.sections.len(),
                    section,
                    relocation,
                );
                probe.lazy_relas = &[];
                probe.alloc_rela_count = 1;
                let result = scan(
                    context,
                    FileId::from_usize_unchecked(file),
                    &probe,
                    placement,
                )?;
                if result
                    .imports
                    .iter()
                    .any(|&(target, kind)| target == global && kind == ImportKind::Direct)
                {
                    sites.push(DirectSite {
                        section: InputSectionId::new(
                            FileId::from_usize_unchecked(file),
                            SectionId::from_usize_unchecked(section),
                        ),
                        relocation: index,
                        global,
                    });
                }
            }
        }
    }
    Ok((!sites.is_empty()).then(|| Box::new(DirectSites::new(sites))))
}
