//! Archive-member reachability and extraction.
mod engine;
mod group_libraries;
use anyhow::Result;
use bald_input_materialize::PreParsed;
use bald_input_types::{LoadedFile, ObjectFile, RawInput};
use bald_resolve_extract_demand::DemandCatalog;
use bald_resolve_extract_types::{LtoObjects, Roots, Selection, WhyExtract};
/// Select before loading the plugin; absent IR summaries use the conservative fallback.
pub fn select_live_raw<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[RawInput<'link>],
    roots: Roots<'_>,
) -> Result<Option<Vec<bool>>> {
    Ok(select_raw(storage, files, roots)?.map(|selection| selection.live))
}
/// [`select_live_raw`], with the order the members are extracted in.
pub fn select_raw<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[RawInput<'link>],
    roots: Roots<'_>,
) -> Result<Option<Selection>> {
    select_raw_recorded(storage, files, roots, None)
}
/// Pre-codegen extraction with the same reason recorder as native extraction.
pub fn select_raw_recorded<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[RawInput<'link>],
    roots: Roots<'_>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Option<Selection>> {
    if files.iter().any(|file| matches!(file, RawInput::Lto(unit) if unit.syms.is_none())) {
        return Ok(None);
    }
    let lto = LtoObjects { libcalls: roots.lto.libcalls, ..Default::default() };
    let roots = Roots { lto, ..roots };
    Ok(Some(engine::select_live_inputs(storage, files, roots, None, None, why, None, None)?))
}
/// Return immutable DSO tables for a later fresh query over unchanged libraries.
pub fn select_raw_recorded_with_catalog<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[RawInput<'link>],
    roots: Roots<'_>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
    catalog: &mut Option<DemandCatalog>,
) -> Result<Option<Selection>> {
    *catalog = None;
    if files.iter().any(|file| matches!(file, RawInput::Lto(unit) if unit.syms.is_none())) {
        return Ok(None);
    }
    let lto = LtoObjects { libcalls: roots.lto.libcalls, ..Default::default() };
    let roots = Roots { lto, ..roots };
    Ok(Some(engine::select_live_inputs(storage, files, roots, None, None, why, Some(catalog), None)?))
}
/// Select ordinary archive members directly from the expansion table while pipelining parses into the materializer's indexed slots.
pub fn select_live_raw_pipelined<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[RawInput<'link>],
    roots: Roots<'_>,
    pre: Option<&PreParsed<'link>>,
    on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Selection> {
    debug_assert!(!files.iter().any(|file| matches!(file, RawInput::Lto(_))));
    engine::select_live_inputs(storage, files, roots, pre, on_parsed, why, None, None)
}
/// Select materialized members while optionally pipelining their full parses.
pub fn select_live_pipelined<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[LoadedFile<'link>],
    roots: Roots<'_>,
    pre: Option<&PreParsed<'link>>,
    on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Selection> {
    engine::select_live_inputs(storage, files, roots, pre, on_parsed, why, None, None)
}
