//! Final base-relative classifications after dynamic selection.
use bald_input_types::FileRef;
use bald_layout_types::GlobalSet;
use bald_reloc::BaseRelativeDynamic;
use bald_reloc_scan::GF_BASE_REL;
use bald_resolve_types::{Definition, Resolution};

pub fn finalize_global_flags(
    _files: &[FileRef],
    resolution: &Resolution,
    dynamic: Option<BaseRelativeDynamic<'_>>,
    preemptible: &GlobalSet,
    global_flags: &mut [u8],
) {
    if let Some(info) = dynamic
        && !info.shared
    {
        for &gidx in info.plt_map.keys() {
            if matches!(resolution.globals[gidx.index()].def, Definition::Dynamic { .. }) {
                global_flags[gidx.index()] |= GF_BASE_REL;
            }
        }
        for copy in info.copies {
            global_flags[copy.global.index()] |= GF_BASE_REL;
        }
    }
    // With .dynamic discarded there is no loader choosing an interposed
    // address. Keep the scan's locally bound, base-relative classification.
    if dynamic.is_some() {
        for gidx in preemptible.iter() {
            let global = &resolution.globals[gidx.index()];
            let protected_object = global.visibility() == 3
                && match global.def {
                    Definition::Section(r) => {
                        let file = &_files[r.file.index()];
                        let kind = file.symbols[r.sym.index()].sym_type();
                        kind == bald_elf_types::STT_OBJECT
                            || kind == bald_elf_types::STT_FUNC
                                && matches!(file.e_machine, bald_elf_types::EM_386 | bald_elf_types::EM_X86_64)
                    }
                    Definition::Common { .. }
                    | Definition::LinkerDefined
                    | Definition::Absolute { .. }
                    | Definition::WeakUndef
                    | Definition::DeferredUndef
                    | Definition::Dynamic { .. }
                    | Definition::DiscardedCommon { .. } => false,
                };
            if !protected_object {
                global_flags[gidx.index()] &= !GF_BASE_REL;
            }
        }
    }
    #[cfg(debug_assertions)]
    for gidx in (0..resolution.globals.len()).map(bald_input_types::GlobalId::from_usize_unchecked) {
        debug_assert_eq!(
            global_flags[gidx.index()] & GF_BASE_REL != 0,
            bald_reloc::base_relative_global(_files, resolution, dynamic, gidx),
            "cached base-relative classification differs for global {}",
            gidx.get()
        );
    }
}
