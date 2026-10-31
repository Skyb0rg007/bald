//! Loader binding of exported, waived strong undefined references.
use bald_input_types::GlobalId;
use bald_reloc_scan::{GF_DYNAMIC, GF_INTERPOSABLE};
use bald_resolve_types::{Definition, Resolution};
pub fn mark(
    resolution: &Resolution<'_>,
    flags: &mut [u8],
    (files, dsos): (
        &[bald_input_types::FileRef<'_>],
        &[bald_dynamic::SharedObject<'_>],
    ),
    enabled: bool,
    export: bool,
    list: Option<&bald_version_script::DynamicList>,
) {
    if !enabled
        || !files.iter().any(|file| {
            matches!(
                file.e_machine,
                bald_elf_types::EM_X86_64 | bald_elf_types::EM_386
            )
        })
    {
        return;
    }
    let referenced = std::cell::LazyCell::new(|| {
        dsos.iter()
            .flat_map(|dso| &dso.refs)
            .filter(|reference| reference.kind != bald_dynamic::DsoRefKind::Needed)
            .map(|reference| reference.name)
            .collect::<rustc_hash::FxHashSet<_>>()
    });
    for id in resolution.undefined.iter().copied().chain(
        (resolution.undefined_tail..resolution.globals.len()).map(GlobalId::from_usize_unchecked),
    ) {
        let global = &resolution.globals[id.index()];
        if matches!(global.def, Definition::WeakUndef)
            && global.strong_ref.is_some()
            && global.visibility() == 0
            && (export
                || list.is_some_and(|list| list.matches(global.name, false))
                || referenced.contains(global.name))
        {
            flags[id.index()] = GF_DYNAMIC | GF_INTERPOSABLE;
        }
    }
}

pub fn readonly_weak(files: &[bald_input_types::FileRef<'_>], lld: bool, pie: bool) -> bool {
    !lld && pie
        && files
            .iter()
            .find(|file| file.e_machine != 0)
            .is_some_and(|file| file.e_machine == bald_elf_types::EM_X86_64)
}
