use bald_input_types::{FileId, GsymMeta, LazySym, LoadedFile, ObjectFile, RawInput};

/// A symbol-level view shared by materialized inputs and pre-plugin raw input.
pub enum ExtractionView<'a, 'link> {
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

pub trait ExtractionInput<'link>: Sync {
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
