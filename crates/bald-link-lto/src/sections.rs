//! Supply LLD's used encapsulation sections to each LLVMgold codegen route.
use anyhow::Result;
use bald_link_lto_plugin::PluginSetup;
use bald_lto_resolution::{ClaimedFile, NativeSymbols};
use rustc_hash::FxHashSet;

pub(super) fn apply<'link>(
    plugins: &mut [PluginSetup<'link>],
    native: &NativeSymbols<'_>,
    claimed: &[ClaimedFile<'_>],
) -> Result<()> {
    if !plugins.iter().any(|s| !s.gcc && s.plugin.needs_section_policy()) {
        return Ok(());
    }
    let roots: FxHashSet<_> = native
        .symbol_names()
        .chain(claimed.iter().flat_map(|file| &file.symbols).map(|s| s.name.as_slice()))
        .filter_map(bald_resolve_types::start_stop_target)
        .collect();
    let roots: Vec<String> = roots.into_iter().map(|s| String::from_utf8_lossy(s).into_owned()).collect();
    for setup in plugins.iter_mut().filter(|s| !s.gcc) {
        setup.plugin.set_section_roots(&roots)?;
        if let Some(plan) = &mut setup.index {
            plan.set_section_roots(&roots);
        }
    }
    Ok(())
}
