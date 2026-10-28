//! PE LTO option projection and non-image outputs.
pub mod emit;
use bald_llvm_lto_adapter::adapter::Options;
use bald_llvm_lto_types::Tuning;

pub fn adapter(tuning: &Tuning, force_multiple: bool) -> Options {
    let mut options = Options {
        force_multiple,
        ..Default::default()
    };
    if let Some(thin) = &tuning.thin_lto {
        options.index_only = thin.index_only;
        options.emit_imports = thin.emit_imports && thin.index_only;
        options.linked_objects = thin.linked_objects.clone();
        options.prefix_replace = thin.prefix_replace.clone();
        options.suffix_replace = thin.suffix_replace.clone();
    }
    options
}
pub fn index_only(tuning: &Tuning) -> bool {
    tuning.thin_lto.as_ref().is_some_and(|thin| thin.index_only)
}
