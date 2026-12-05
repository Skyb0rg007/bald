//! Forced roots an earlier regular object already settles.
use crate::{ExtractionInput, ExtractionView};

/// `-u` names that a regular object read before any archive member already
/// defines cannot extract anything: by the time GNU ld or LLD reaches an
/// archive the name is defined. Drop them so an implicit entry root such as
/// crt1.o's `_start` keeps the unforced extraction route. None keeps all.
pub fn early_undefined_roots<'link, T: ExtractionInput<'link>>(
    files: &[T],
    forced: &[bald_script_name::Name],
    allowed: bool,
) -> Option<Vec<bald_script_name::Name>> {
    if !allowed || forced.is_empty() {
        return None;
    }
    let mut defined = rustc_hash::FxHashSet::default();
    for file in files {
        match file.extraction_view() {
            ExtractionView::Object(object) => defined.extend(
                object.symbols[object.first_global..]
                    .iter()
                    .filter(|symbol| !symbol.is_undef() && !symbol.is_common())
                    .map(|symbol| object.sym_name(symbol)),
            ),
            ExtractionView::Dso(_) => {}
            ExtractionView::Summary { .. } => break,
        }
    }
    let kept: Vec<_> = forced.iter().filter(|name| !defined.contains(name.as_bytes())).cloned().collect();
    (kept.len() < forced.len()).then_some(kept)
}
