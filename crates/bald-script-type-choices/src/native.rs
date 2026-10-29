//! Immutable input metadata shared by a script's assignment graph.
use bald_elf_types::STT_OBJECT;
use bald_input_types::FileRef;
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;

#[derive(Clone, Copy)]
pub enum Native {
    Value((u8, u8)),
    /// The type follows assignment history; only visibility is immutable.
    Script(u8),
}

#[derive(Default)]
pub struct NativeTypes(FxHashMap<Vec<u8>, Option<Native>>);

impl NativeTypes {
    pub fn get(
        &mut self,
        name: &[u8],
        files: &[FileRef<'_>],
        resolution: &Resolution<'_>,
    ) -> Option<Native> {
        if let Some(source) = self.0.get(name) {
            return *source;
        }
        let source = resolution.lookup(name).and_then(|global| {
            let visibility = global.visibility();
            Some(match global.def {
                Definition::Section(origin) => Native::Value((
                    files[origin.file.index()].symbols[origin.sym.index()].sym_type(),
                    visibility,
                )),
                Definition::Dynamic { sym_type, .. } | Definition::Absolute { sym_type, .. } => {
                    Native::Value((sym_type, visibility))
                }
                Definition::Common { .. } => Native::Value((STT_OBJECT, visibility)),
                Definition::LinkerDefined => Native::Script(visibility),
                Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::DiscardedCommon { .. } => return None,
            })
        });
        self.0.insert(name.to_vec(), source);
        source
    }
}
