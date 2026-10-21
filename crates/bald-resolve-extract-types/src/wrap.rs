//! Whether LLD's wrap option has an eager original symbol to redirect.
use crate::{ExtractionInput, ExtractionView};
use bald_input_types::LazySym;

pub fn eager_original<'link, T: ExtractionInput<'link>>(files: &[T], name: &[u8]) -> bool {
    files.iter().any(|file| match file.extraction_view() {
        ExtractionView::Object(object) => object.symbols[object.first_global..]
            .iter()
            .any(|symbol| object.sym_name(symbol) == name),
        ExtractionView::Summary {
            syms, lazy: false, ..
        } => syms.iter().any(|symbol| {
            let (LazySym::Def(original)
            | LazySym::StrongDef(original)
            | LazySym::Common(original)
            | LazySym::StrongUndef(original)
            | LazySym::WeakUndef(original)) = symbol;
            *original == name
        }),
        ExtractionView::Dso(dso) => {
            dso.defs.contains_key(name) || dso.refs.iter().any(|reference| reference.name == name)
        }
        ExtractionView::Summary { lazy: true, .. } => false,
    })
}
