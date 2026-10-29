//! Recover the regular definition visible when GNU read a shared definition.
use bald_elf_types::{SHF_EXCLUDE, STB_WEAK, STT_NOTYPE, STT_OBJECT};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{
    Definition, PositionalHistory, RANK_COMMON, RANK_STRONG, RANK_UNDEF, RANK_WEAK, Resolution,
};
use rustc_hash::{FxHashMap, FxHashSet};
type Event = (usize, usize, u8, u8);
#[derive(Default)]
pub(super) struct NativeTypes {
    candidates: Option<FxHashSet<GlobalId>>,
    events: Option<FxHashMap<GlobalId, Vec<Event>>>,
}
pub(super) struct Inputs<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub discarded: &'a [Option<Vec<bool>>],
    pub positions: &'a [usize],
    pub arrivals: Option<&'a [u32]>,
}
impl NativeTypes {
    pub fn before(
        &mut self,
        resolution: &Resolution<'_>,
        input: &Inputs<'_, '_>,
        id: GlobalId,
        at: usize,
    ) -> Option<u8> {
        let candidates = self.candidates.get_or_insert_with(|| {
            resolution
                .positional_history
                .iter()
                .filter_map(|history| {
                    let global = match *history {
                        PositionalHistory::WeakDefinition { global, .. }
                        | PositionalHistory::CommonDefinition { global, .. } => global,
                        PositionalHistory::Demand { .. } => return None,
                    };
                    let symbol = &resolution.globals[global.index()];
                    (symbol.rank != RANK_UNDEF
                        && matches!(
                            symbol.def,
                            Definition::Section(_)
                                | Definition::Common { .. }
                                | Definition::Absolute { .. }
                        ))
                    .then_some(global)
                })
                .collect()
        });
        if !candidates.contains(&id) {
            return None;
        }
        // Only a nominated regular winner which replaced an earlier native
        // definition reaches this walk. Cache all such histories in one pass.
        let events = self.events.get_or_insert_with(|| {
            let mut events: FxHashMap<GlobalId, Vec<Event>> = FxHashMap::default();
            for (file_index, file) in input.files.iter().enumerate() {
                let position = super::replay::position(
                    input
                        .positions
                        .get(file_index)
                        .copied()
                        .unwrap_or(file_index),
                    input.arrivals,
                );
                for (offset, (symbol, &global)) in file.symbols[file.first_global..]
                    .iter()
                    .zip(resolution.file_globals[file_index].iter())
                    .enumerate()
                {
                    if symbol.is_undef() || !candidates.contains(&global) {
                        continue;
                    }
                    if let Some(section) = file.sym_real_section(file.first_global + offset)
                        && (file.sections[section.index()].sh_flags & SHF_EXCLUDE != 0
                            || input.discarded[file_index]
                                .as_ref()
                                .is_some_and(|mask| mask[section.index()]))
                    {
                        continue;
                    }
                    let rank = if symbol.is_common() {
                        RANK_COMMON
                    } else if symbol.binding() == STB_WEAK {
                        RANK_WEAK
                    } else {
                        RANK_STRONG
                    };
                    let kind = if symbol.is_common() && symbol.sym_type() == STT_NOTYPE {
                        STT_OBJECT
                    } else {
                        symbol.sym_type()
                    };
                    events
                        .entry(global)
                        .or_default()
                        .push((position, offset, rank, kind));
                }
            }
            for events in events.values_mut() {
                events.sort_by_key(|event| (event.0, event.1));
            }
            events
        });
        events
            .get(&id)?
            .iter()
            .take_while(|event| event.0 < at)
            .fold(None, |old: Option<(u8, u8)>, event| {
                if old.is_none_or(|old| event.2 > old.0) {
                    Some((
                        event.2,
                        if event.3 == STT_NOTYPE {
                            old.map_or(STT_NOTYPE, |old| old.1)
                        } else {
                            event.3
                        },
                    ))
                } else {
                    old
                }
            })
            .map(|(_, kind)| kind)
    }
}
