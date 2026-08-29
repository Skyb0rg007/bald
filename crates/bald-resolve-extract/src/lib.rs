//! Archive-member reachability and extraction.

mod engine;

use anyhow::Result;
use bald_input_materialize::PreParsed;
use bald_input_types::{FileId, GsymMeta, LazySym, LoadedFile, ObjectFile, RawInput};

/// Archive member extraction as a reachability fixpoint (mold's model).
///
/// Eager files are live. A lazy file becomes live when a strong undefined
/// reference has no live definition and this member is the first provider, or
/// when it upgrades a live tentative COMMON definition to a real definition.
/// Weak undefined references never extract members, but bind to a member that
/// was extracted for another reason.
pub fn select_live<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[LoadedFile<'link>],
    undefined: &[String],
    wrap: &[String],
) -> Result<Vec<bool>> {
    select_live_pipelined(storage, files, undefined, wrap, None, None, None)
}

/// A symbol-level view shared by materialized inputs and pre-plugin raw input.
pub(crate) enum ExtractionView<'a, 'link> {
    Object(&'a ObjectFile<'link>),
    Summary {
        name: &'link str,
        data: &'link [u8],
        syms: &'link [LazySym<'link>],
        meta: &'link [GsymMeta],
        lazy: bool,
    },
    Dso(&'a bald_dynamic::SharedObject<'link>),
}

pub(crate) trait ExtractionInput<'link>: Sync {
    fn extraction_view(&self) -> ExtractionView<'_, 'link>;
}

impl<'link> ExtractionInput<'link> for LoadedFile<'link> {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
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

impl<'link> ExtractionInput<'link> for RawInput<'link> {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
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
pub struct WhyExtract<'link> {
    pub member: FileId,
    pub referrer: WhyReferrer,
    pub symbol: &'link [u8],
}

/// The origin of the undefined reference that extracted an archive member.
#[derive(Clone, Copy)]
pub enum WhyReferrer {
    /// A `-u NAME` option references a symbol no input does.
    CommandLine,
    File(FileId),
}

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
