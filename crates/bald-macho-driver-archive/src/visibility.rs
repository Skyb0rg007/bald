//! Archive-selected IR visibility, kept separate from emitted object liveness.
use anyhow::Result;
use bald_llvm_lto::Session;
use bald_macho_load_types::LoadedState;
use rustc_hash::FxHashSet;

pub fn hidden_definitions(state: &LoadedState<'_>, lto: &Session) -> Result<FxHashSet<Vec<u8>>> {
    let prefixes: Vec<_> = state.hidden_archives.iter().map(|p| format!("{}(", p.display())).collect();
    if prefixes.is_empty() {
        return Ok(FxHashSet::default());
    }
    let mut winners: rustc_hash::FxHashMap<&[u8], (u32, bool)> = Default::default();
    for module in &state.bitcode {
        let hidden = module.name().is_some_and(|name| prefixes.iter().any(|p| name.starts_with(p)));
        for (name, flags) in &module.metadata(lto)?.symbols {
            let kind = flags & 0x700;
            if matches!(kind, 0x400 | 0x500) {
                continue;
            }
            let entry = winners.entry(name).or_insert((kind, hidden));
            if (entry.0 == 0x300 && kind != 0x300) || (entry.0 == 0x200 && kind == 0x100) {
                *entry = (kind, hidden);
            }
        }
    }
    Ok(winners.into_iter().filter(|(_, (_, hidden))| *hidden).map(|(name, _)| name.to_vec()).collect())
}
