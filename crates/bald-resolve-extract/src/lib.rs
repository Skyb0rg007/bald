//! Archive-member reachability and extraction.
mod engine;
use anyhow::Result;
use bald_input_materialize::PreParsed;
use bald_input_types::{LoadedFile, ObjectFile, RawInput};
use bald_resolve_extract_types::WhyExtract;
pub struct Selection {
    pub script_undefined: Option<Vec<bald_script_name::Name>>,
    pub live: Vec<bool>,
    pub order: Vec<usize>,
    pub load_order: Option<Vec<u32>>,
    /// Sparse backward-load positions; forward members join at their archive.
    pub load_at: Vec<(usize, usize)>,
}
/// The names extraction starts from besides the inputs' own references.
#[derive(Clone, Copy, Default)]
pub struct Roots<'a> {
    pub excluded_libraries: &'a [String],
    pub expressions: Option<&'a bald_resolve_extract_types::expressions::Plan>,
    pub undefined: &'a [bald_script_name::Name],
    pub definitions: &'a [(Vec<u8>, usize, bool)],
    pub forced: &'a [bald_script_name::Name],
    pub wrap: &'a [String],
    pub lto: LtoObjects<'a>,
    pub ld_lld: bool,
    pub keep_commons: bool,
    pub skip_backward: bool,
    pub skip_backward_from_dsos: bool,
}
/// The objects an LTO plugin compiled, among the inputs.
#[derive(Clone, Copy, Default)]
pub struct LtoObjects<'a> {
    pub start: usize,
    pub count: usize,
    pub references: &'a [String],
    pub undefined: &'a [bald_script_name::Name],
}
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
    if files
        .iter()
        .any(|file| matches!(file, RawInput::Lto(unit) if unit.syms.is_none()))
    {
        return Ok(None);
    }
    let roots = Roots {
        lto: LtoObjects::default(),
        ..roots
    };
    Ok(Some(engine::select_live_inputs(
        storage, files, roots, None, None, why,
    )?))
}
/// Select ordinary archive members directly from the expansion table while
/// pipelining parses into the materializer's indexed slots.
pub fn select_live_raw_pipelined<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[RawInput<'link>],
    roots: Roots<'_>,
    pre: Option<&PreParsed<'link>>,
    on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Selection> {
    debug_assert!(!files.iter().any(|file| matches!(file, RawInput::Lto(_))));
    engine::select_live_inputs(storage, files, roots, pre, on_parsed, why)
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
    engine::select_live_inputs(storage, files, roots, pre, on_parsed, why)
}
