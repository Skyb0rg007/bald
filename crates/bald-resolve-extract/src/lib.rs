//! Archive-member reachability and extraction.

mod engine;

use anyhow::Result;
use bald_input_materialize::PreParsed;
use bald_input_types::{LoadedFile, ObjectFile, RawInput};

use bald_resolve_extract_types::WhyExtract;

/// Select archive members before the linker plugin is loaded. Raw LLVM
/// bitcode without a symbol summary retains the conservative fallback.
pub fn select_live_raw<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[RawInput<'link>],
    undefined: &[String],
    wrap: &[String],
) -> Result<Option<Vec<bool>>> {
    if files
        .iter()
        .any(|file| matches!(file, RawInput::Lto(unit) if unit.syms.is_none()))
    {
        return Ok(None);
    }
    Ok(Some(engine::select_live_inputs(
        storage, files, undefined, wrap, None, None, None,
    )?))
}

/// Select ordinary archive members directly from the expansion table while
/// pipelining parses into the materializer's indexed slots.
pub fn select_live_raw_pipelined<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[RawInput<'link>],
    undefined: &[String],
    wrap: &[String],
    pre: Option<&PreParsed<'link>>,
    on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Vec<bool>> {
    debug_assert!(!files.iter().any(|file| matches!(file, RawInput::Lto(_))));
    engine::select_live_inputs(storage, files, undefined, wrap, pre, on_parsed, why)
}

/// Select materialized archive members and optionally overlap full parsing of
/// extracted members with the serial reachability drain.
pub fn select_live_pipelined<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[LoadedFile<'link>],
    undefined: &[String],
    wrap: &[String],
    pre: Option<&PreParsed<'link>>,
    on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Vec<bool>> {
    engine::select_live_inputs(storage, files, undefined, wrap, pre, on_parsed, why)
}
