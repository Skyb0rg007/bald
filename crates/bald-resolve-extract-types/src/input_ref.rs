use crate::{ExtractionInput, ExtractionView};
use bald_dynamic::SharedObject;
use bald_input_types::{GsymMeta, LazySym, LoadedFile, LtoUnit, MemberUnit, ObjectFile, RawInput};
use std::sync::atomic::Ordering;

/// Any linker input, for the rare paths that need not be specialized per
/// input type: the GC backward-reference replay reads its inputs through
/// this one type, so the engine copy it uses is compiled once rather than
/// once per input type. Like `RawInput` and `LoadedFile`, it is one pointer
/// and a tag, and every accessor is one match.
#[derive(Clone, Copy)]
pub enum InputRef<'a, 'link> {
    /// A parsed relocatable object.
    Object(&'link ObjectFile<'link>),
    /// Possible LTO input, unparsed until the plugin claims it.
    Lto(&'link LtoUnit<'link>),
    /// An archive member with its symbol summary.
    Member(&'link MemberUnit<'link>),
    Dso(&'a SharedObject<'link>),
    /// A temporary summary standing in for another input's symbols.
    Summary(&'a InputSummary<'link>),
}
const _: [(); 2 * size_of::<usize>()] = [(); size_of::<InputRef<'static, 'static>>()];

/// Symbols that stand in for an input's own, with the input's other
/// properties as they were when the summary was made. Extraction never
/// changes them: inputs are grouped and ranked before it starts.
pub struct InputSummary<'link> {
    pub name: &'link str,
    pub data: &'link [u8],
    pub syms: &'link [LazySym<'link>],
    pub meta: &'link [GsymMeta],
    pub lazy: bool,
    grouped: bool,
    archive_name_len: u32,
    rank: u32,
    read_until: u32,
}

impl<'link> InputSummary<'link> {
    /// Stands in for `original`, which must not be a plugin input: those
    /// have no queries a summary could replace.
    pub fn new(
        original: InputRef<'_, 'link>,
        name: &'link str,
        data: &'link [u8],
        (syms, meta): (&'link [LazySym<'link>], &'link [GsymMeta]),
        lazy: bool,
    ) -> Self {
        debug_assert!(!original.is_plugin_input() && original.extraction_queries_complete());
        Self {
            name,
            data,
            syms,
            meta,
            lazy,
            grouped: original.grouped(),
            archive_name_len: original.archive_name_len(),
            rank: original.rank(),
            read_until: original.read_until(),
        }
    }
}

impl<'a, 'link> From<&'a RawInput<'link>> for InputRef<'a, 'link> {
    #[inline(always)]
    fn from(input: &'a RawInput<'link>) -> Self {
        match input {
            RawInput::Object(object) => Self::Object(object),
            RawInput::Lto(unit) => Self::Lto(unit),
            RawInput::Member(unit) => Self::Member(unit),
            RawInput::Dso(dso) => Self::Dso(dso),
        }
    }
}

impl<'a, 'link> From<&'a LoadedFile<'link>> for InputRef<'a, 'link> {
    #[inline(always)]
    fn from(input: &'a LoadedFile<'link>) -> Self {
        match input {
            LoadedFile::Eager(object) => Self::Object(object),
            LoadedFile::Lazy(unit) => Self::Member(unit),
            LoadedFile::Dso(dso) => Self::Dso(dso),
        }
    }
}

/// `files` as `InputRef`s.
pub fn input_refs<'a, 'link, T>(files: &'a [T]) -> Vec<InputRef<'a, 'link>>
where
    &'a T: Into<InputRef<'a, 'link>>,
{
    files.iter().map(Into::into).collect()
}

impl<'a, 'link> InputRef<'a, 'link> {
    /// The extraction view, borrowed for as long as the input is.
    #[inline]
    pub fn view(self) -> ExtractionView<'a, 'link> {
        match self {
            InputRef::Object(object) => ExtractionView::Object(object),
            InputRef::Lto(unit) => ExtractionView::Summary {
                name: unit.name,
                data: unit.data,
                syms: unit.syms.unwrap_or(&[]),
                meta: unit.meta,
                lazy: unit.lazy,
            },
            InputRef::Member(unit) => ExtractionView::Summary {
                name: unit.name,
                data: unit.data,
                syms: unit.syms,
                meta: unit.meta,
                lazy: true,
            },
            InputRef::Dso(dso) => ExtractionView::Dso(dso),
            InputRef::Summary(summary) => ExtractionView::Summary {
                name: summary.name,
                data: summary.data,
                syms: summary.syms,
                meta: summary.meta,
                lazy: summary.lazy,
            },
        }
    }
}

impl<'link> ExtractionInput<'link> for InputRef<'_, 'link> {
    #[inline]
    fn is_plugin_input(&self) -> bool {
        matches!(self, InputRef::Lto(_))
    }
    #[inline]
    fn grouped(&self) -> bool {
        match self {
            InputRef::Lto(unit) => unit.grouped.load(Ordering::Relaxed),
            InputRef::Member(unit) => unit.grouped.load(Ordering::Relaxed),
            InputRef::Dso(dso) => dso.grouped,
            InputRef::Object(_) => false,
            InputRef::Summary(summary) => summary.grouped,
        }
    }
    #[inline]
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        self.view()
    }
    #[inline]
    fn extraction_queries_complete(&self) -> bool {
        !matches!(self, InputRef::Lto(unit) if unit.syms.is_none())
    }
    #[inline]
    fn archive_name_len(&self) -> u32 {
        match self {
            InputRef::Object(object) => object.origin.archive_name_len(),
            InputRef::Lto(unit) => unit.archive_name_len,
            InputRef::Member(unit) => unit.archive_name_len,
            InputRef::Dso(_) => 0,
            InputRef::Summary(summary) => summary.archive_name_len,
        }
    }
    #[inline]
    fn rank(&self) -> u32 {
        match self {
            InputRef::Object(object) => object.origin.rank(),
            InputRef::Lto(unit) => unit.rank,
            InputRef::Member(unit) => unit.rank,
            InputRef::Dso(dso) => dso.rank,
            InputRef::Summary(summary) => summary.rank,
        }
    }
    #[inline]
    fn read_until(&self) -> u32 {
        match self {
            InputRef::Member(unit) => unit.read_until.load(Ordering::Relaxed),
            InputRef::Lto(unit) => unit.read_until.max(unit.rank),
            InputRef::Object(_) | InputRef::Dso(_) => self.rank(),
            InputRef::Summary(summary) => summary.read_until,
        }
    }
}
