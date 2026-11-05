//! Data words naming exported IFUNCs resolve to the implementation, not the local stub.
use bald_got_types::GotTarget;
use bald_input_types::{FileRef, InputSymbolId};
use bald_layout_types::IpltTable;
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashSet;

pub fn mark_words(files: &[FileRef<'_>], resolution: &Resolution<'_>, exports: &[InputSymbolId], iplt: &mut IpltTable) {
    if exports.is_empty() {
        return;
    }
    // Names and symbol indices can differ across a symver alias; the resolver's
    // section and offset identify the same body in both accepted spellings.
    let identity = |origin: InputSymbolId| {
        let obj = &files[origin.file.index()];
        (origin.file, obj.sym_real_section(origin.sym.index()), obj.symbols[origin.sym.index()].st_value)
    };
    let exported: FxHashSet<_> = exports.iter().copied().map(identity).collect();
    for &target in iplt.slots.keys() {
        let origin = match target {
            GotTarget::Global(id) => match resolution.globals[id.index()].def {
                Definition::Section(origin) => origin,
                Definition::Common { .. }
                | Definition::DiscardedCommon { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. } => continue,
            },
            GotTarget::Local(file, sym) => InputSymbolId::new(file, sym),
        };
        if exported.contains(&identity(origin)) {
            iplt.resolver_words.insert(target);
        }
    }
}
