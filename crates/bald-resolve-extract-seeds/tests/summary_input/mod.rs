//! Summary and DSO extraction inputs shared by the alias and version tests.
use bald_dynamic::SharedObject;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

pub struct Input<'a> {
    pub library: Option<&'a SharedObject<'a>>,
    pub symbols: &'a [LazySym<'a>],
    pub metadata: &'a [GsymMeta],
    pub plugin: bool,
    pub lazy: bool,
}
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn is_plugin_input(&self) -> bool {
        self.plugin
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        self.library.map_or(
            ExtractionView::Summary {
                name: "input",
                data: &[],
                syms: self.symbols,
                meta: self.metadata,
                lazy: self.lazy,
            },
            ExtractionView::Dso,
        )
    }
}

/// Once eager seeds exist, constructing plugin shadows must not revisit DSOs.
pub struct Seeded<'a, 'link>(pub &'a Input<'link>);
impl<'link> ExtractionInput<'link> for Seeded<'_, 'link> {
    fn is_plugin_input(&self) -> bool {
        self.0.plugin
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        assert!(self.0.library.is_none(), "conditional alias facts already belong to the seed");
        self.0.extraction_view()
    }
}
