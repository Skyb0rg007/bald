//! Archive-member reachability and extraction.

mod engine;
pub mod globs;

use anyhow::Result;
use bald_input_materialize::PreParsed;
use bald_input_types::{LoadedFile, ObjectFile, RawInput};

use bald_resolve_extract_types::WhyExtract;

pub struct Selection {
    pub live: Vec<bool>,
    pub order: Vec<usize>,
}

/// The names extraction starts from besides the inputs' own references.
#[derive(Clone, Copy, Default)]
pub struct Roots<'a> {
    /// `-u` and the other command-line roots.
    pub undefined: &'a [bald_script_name::Name],
    /// GNU assignments: name, expanded input position and PROVIDE flag.
    pub definitions: &'a [(Vec<u8>, usize, bool)],
    /// Explicit -u names, read before the inputs in LLD mode.
    pub forced: &'a [bald_script_name::Name],
    pub wrap: &'a [String],
    pub lto: LtoObjects<'a>,
    /// The ld.lld driver: choose among several archives' providers of a
    /// name as lld does, the first on the command line, rather than as GNU
    /// ld's scan does.
    pub ld_lld: bool,
    /// No archive member upgrades a common symbol (lld's default, or
    /// `--no-fortran-common`).
    pub keep_commons: bool,
    /// GNU references (for the second, DSOs') allowed to stay undefined do not extract backward.
    pub skip_backward: bool,
    pub skip_backward_from_dsos: bool,
}

/// The objects an LTO plugin compiled, among the inputs.
#[derive(Clone, Copy, Default)]
pub struct LtoObjects<'a> {
    /// The index of the first, and how many there are.
    pub start: usize,
    pub count: usize,
    /// The names the IR referenced before codegen. A reference to any other
    /// name was added by codegen and is read after every input.
    pub references: &'a [String],
    /// Those of them the IR referenced strongly and did not define: they
    /// extract from the first object as if it still referenced them.
    pub undefined: &'a [bald_script_name::Name],
}

/// Select archive members before the linker plugin is loaded. IR without a
/// readable symbol summary retains the conservative fallback.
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
        storage, files, roots, None, None, None,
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

/// Select materialized archive members and optionally overlap full parsing of
/// extracted members with the serial reachability drain.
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
