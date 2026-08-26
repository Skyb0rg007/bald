//! Archive-member reachability and extraction.

mod engine;

use bald_input_materialize::PreParsed;
use bald_input_types::{GsymMeta, LazySym, LoadedFile, ObjectFile, RawInput};

/// Archive member extraction as a reachability fixpoint (mold's model).
///
/// Eager files are live. A lazy file becomes live when a strong undefined
/// reference has no live definition and this member is the first provider, or
/// when it upgrades a live tentative COMMON definition to a real definition.
/// Weak undefined references never extract members, but bind to a member that
/// was extracted for another reason.
pub fn select_live(files: &[LoadedFile], undefined: &[String], wrap: &[String]) -> Vec<bool> {
    select_live_pipelined(files, undefined, wrap, None, None, None)
}

/// A symbol-level view shared by materialized inputs and pre-plugin raw input.
pub(crate) enum ExtractionView<'a> {
    Object(&'a ObjectFile),
    Summary {
        name: &'static str,
        data: &'static [u8],
        syms: &'a [LazySym],
        meta: &'static [GsymMeta],
        lazy: bool,
    },
    Dso(&'a bald_dynamic::SharedObject),
}

pub(crate) trait ExtractionInput: Sync {
    fn extraction_view(&self) -> ExtractionView<'_>;
}

impl ExtractionInput for LoadedFile {
    fn extraction_view(&self) -> ExtractionView<'_> {
        match self {
            LoadedFile::Eager(object) => ExtractionView::Object(object),
            LoadedFile::Lazy {
                name,
                data,
                syms,
                meta,
            } => ExtractionView::Summary {
                name,
                data,
                syms,
                meta,
                lazy: true,
            },
            LoadedFile::Dso(dso) => ExtractionView::Dso(dso),
        }
    }
}

impl ExtractionInput for RawInput {
    fn extraction_view(&self) -> ExtractionView<'_> {
        match self {
            RawInput::Object(object) => ExtractionView::Object(object),
            RawInput::Lto(unit) => ExtractionView::Summary {
                name: unit.name,
                data: unit.data,
                syms: unit.syms.unwrap_or(&[]),
                meta: unit.meta,
                lazy: unit.lazy,
            },
            RawInput::Member(unit) => ExtractionView::Summary {
                name: unit.name,
                data: unit.data,
                syms: unit.syms,
                meta: unit.meta,
                lazy: true,
            },
            RawInput::Dso(dso) => ExtractionView::Dso(dso),
        }
    }
}

/// Why one archive member joined the link: the symbol that pulled it in and
/// the input whose reference did it.
pub struct WhyExtract {
    pub member: u32,
    /// Index into the same file list, or `WHY_COMMAND_LINE`.
    pub referrer: u32,
    pub symbol: &'static [u8],
}

/// A `-u NAME` on the command line references a symbol no input does.
pub const WHY_COMMAND_LINE: u32 = u32::MAX;

/// Select archive members before the linker plugin is loaded. Raw LLVM
/// bitcode without a symbol summary retains the conservative fallback.
pub fn select_live_raw(
    files: &[RawInput],
    undefined: &[String],
    wrap: &[String],
) -> Option<Vec<bool>> {
    if files
        .iter()
        .any(|file| matches!(file, RawInput::Lto(unit) if unit.syms.is_none()))
    {
        return None;
    }
    Some(engine::select_live_inputs(
        files, undefined, wrap, None, None, None,
    ))
}

/// Select ordinary archive members directly from the expansion table while
/// pipelining parses into the materializer's indexed slots.
pub fn select_live_raw_pipelined(
    files: &[RawInput],
    undefined: &[String],
    wrap: &[String],
    pre: Option<&PreParsed>,
    on_parsed: Option<&(dyn Fn(usize, &'static ObjectFile) + Sync)>,
    why: Option<&mut Vec<WhyExtract>>,
) -> Vec<bool> {
    debug_assert!(!files.iter().any(|file| matches!(file, RawInput::Lto(_))));
    engine::select_live_inputs(files, undefined, wrap, pre, on_parsed, why)
}

/// Select materialized archive members and optionally overlap full parsing of
/// extracted members with the serial reachability drain.
pub fn select_live_pipelined(
    files: &[LoadedFile],
    undefined: &[String],
    wrap: &[String],
    pre: Option<&PreParsed>,
    on_parsed: Option<&(dyn Fn(usize, &'static ObjectFile) + Sync)>,
    why: Option<&mut Vec<WhyExtract>>,
) -> Vec<bool> {
    engine::select_live_inputs(files, undefined, wrap, pre, on_parsed, why)
}
