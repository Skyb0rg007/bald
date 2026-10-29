//! Coordinate COMDAT selection, reachability, folding and section placement.
use anyhow::Result;
use bald_coff::CoffObject;
use bald_pe_comdat::{Comdat, comdat_info, select_with_displaced};
use bald_pe_section_gc::gc::{self, GcOptions};
use bald_pe_section_icf::{IcfOptions, addrsig, icf};
use bald_pe_section_plan::{CallGraphOptions, DefaultMerges, SectionPlan};
use bald_pe_write_plan::IcfMode;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
const PARALLEL_COMDAT_MIN_SECTIONS: usize = 32 * 1024;
pub fn plan_with_security_timed<'a>(
    objects: &'a [CoffObject<'a>],
    gc: Option<GcOptions<'_>>,
    icf: IcfOptions<'_>,
    discovery: bald_pe_section_discovery::DiscoveryOptions,
    slotted: Option<&rustc_hash::FxHashSet<String>>,
    call_graph: CallGraphOptions<'_>,
    phase: &mut dyn FnMut(&str),
) -> Result<SectionPlan<'a>> {
    let total_sections: usize = objects.iter().map(|object| object.sections.len()).sum();
    let mut comdat_info: Vec<_> =
        if total_sections >= PARALLEL_COMDAT_MIN_SECTIONS && rayon::current_num_threads() > 1 {
            let classified: Vec<Result<_>> = objects.par_iter().map(comdat_info).collect();
            classified.into_iter().collect::<Result<_>>()?
        } else {
            objects.iter().map(comdat_info).collect::<Result<_>>()?
        };
    phase("pe-comdat-info");
    let mut warnings = Vec::new();
    let mut gnu_warnings = Vec::new();
    let mut comdat_kept = if discovery.gnu_ld {
        bald_pe_comdat::select_comdats_gnu(
            objects,
            &comdat_info,
            discovery.force_multiple.then_some(&mut warnings),
            &mut gnu_warnings,
        )?
    } else {
        select_with_displaced(
            objects,
            &mut comdat_info,
            discovery.mingw,
            discovery.force_multiple.then_some(&mut warnings),
        )?
    };
    warnings.extend(gnu_warnings);
    phase("pe-comdat-select");
    // What selection kept, to tell collected COMDATs from rejected ones.
    let selected = gc.is_some().then(|| comdat_kept.clone());
    let gc_key = icf.reuse.zip(gc).map(|(_, options)| {
        bald_pe_section_reuse::key(
            objects,
            &comdat_info,
            &comdat_kept,
            None,
            format!("{options:?}").as_bytes(),
            false,
        )
    });
    let definitions = if let Some((session, key)) = icf.reuse.zip(gc_key)
        && let Some(kept) = bald_pe_section_reuse::load_masks(session, key, objects)
    {
        comdat_kept = kept;
        None
    } else {
        let definitions = gc
            .map(|options| {
                gc::retain_reachable_reusing(
                    objects,
                    &comdat_info,
                    &mut comdat_kept,
                    options,
                    phase,
                    icf.reuse,
                )
            })
            .transpose()?;
        if let Some((session, key)) = icf.reuse.zip(gc_key) {
            bald_pe_section_reuse::record_masks(session, key, &comdat_kept);
        }
        definitions
    };
    phase("pe-gc");
    let folds = if icf.mode.enabled() {
        let unique = (icf.mode == IcfMode::Safe)
            .then(|| addrsig::keep_unique(objects, icf))
            .transpose()?;
        let key = icf.reuse.map(|_| {
            bald_pe_section_reuse::key(
                objects,
                &comdat_info,
                &comdat_kept,
                unique.as_deref(),
                format!(
                    "{:?}|{:?}|{}|{:?}",
                    icf.mode, icf.exports, icf.export_all, icf.filter
                )
                .as_bytes(),
                true,
            )
        });
        bald_pe_section_reuse::folds(icf.reuse, key.unwrap_or_default(), objects, || {
            icf::fold_reusing(
                objects,
                &comdat_info,
                &comdat_kept,
                definitions,
                unique.as_deref(),
                phase,
                icf.reuse,
            )
        })
    } else {
        drop(definitions);
        FxHashMap::default()
    };
    phase("pe-icf");
    let mut discovered = bald_pe_section_discovery::discover(
        objects,
        &comdat_kept,
        selected.as_deref(),
        &folds,
        discovery,
    );
    for (placements, roles) in discovered.placements.iter_mut().zip(&comdat_info) {
        for (placement, role) in placements.iter_mut().zip(roles) {
            placement.local_only = matches!(role, Some(Comdat::LocalOnly));
        }
    }
    phase("pe-section-discovery");
    discovered.contributions = bald_pe_section_order::order(
        objects,
        &discovered.placements,
        &folds,
        discovered.contributions,
        call_graph,
        phase,
    )?;
    let mut plan = bald_pe_section_placement::place(
        objects,
        discovered,
        comdat_info,
        folds,
        discovery.guard_cf,
        match (discovery.lld_link, discovery.mingw_names) {
            (_, true) => DefaultMerges::MinGw,
            (true, false) => DefaultMerges::Msvc,
            (false, false) => DefaultMerges::None,
        },
        slotted,
    )?;
    if discovery.warn_multiple {
        // Ahead of what placement reported (`/MERGE` conflicts).
        warnings.append(&mut plan.warnings);
        plan.warnings = warnings;
    }
    Ok(plan)
}
