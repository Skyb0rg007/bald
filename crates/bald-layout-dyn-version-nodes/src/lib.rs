//! GNU version-node globals created only after actual marker exports settle.
use anyhow::Result;
use bald_dynamic::SharedObject;
use bald_elf_types::STT_OBJECT;
use bald_error::implementation::message;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, GlobalId};
use bald_layout_dyn_select::DynamicSelection;
use bald_layout_types::GlobalSet;
use bald_resolve_defsym::{JustSymbol, bind_just_symbol};
use bald_resolve_types::{
    Definition, InheritedVersionNodes, NodeOriginal, RANK_STRONG, Resolution, ScriptSection,
    ScriptSymbol, intern_extra, name_confirm, name_hash, shard_of_hash,
};
use rustc_hash::{FxHashMap, FxHashSet};

/// Ordinary preparation shares resolution with the read-only unwind scans.
/// Only inherited GNU nodes require exclusive access to append real globals.
pub enum ResolutionAccess<'a, 'link> {
    ReadOnly(&'a Resolution<'link>),
    Mutable(&'link LinkStorage, &'a mut Resolution<'link>),
}
impl<'link> ResolutionAccess<'_, 'link> {
    #[inline]
    pub fn get(&self) -> &Resolution<'link> {
        match self {
            Self::ReadOnly(state) => state,
            Self::Mutable(_, state) => state,
        }
    }
    pub fn finish(&mut self, files: &[FileRef], tables: NodeTables<'_>) -> Result<()> {
        if let Self::Mutable(storage, state) = self {
            append(storage, state, files, tables)?;
        }
        Ok(())
    }
}

pub fn needed(dsos: &[SharedObject], dependencies: &[SharedObject], state: &Resolution) -> bool {
    !state.start_stop_defined.is_empty()
        && dsos.iter().chain(dependencies).any(|dso| {
            dso.has_version_definitions
                && state.start_stop_defined.iter().any(|id| {
                    dso.defs
                        .get(state.globals[id.index()].name)
                        .is_some_and(|sym| sym.version.is_some())
                })
        })
}

pub struct NodeTables<'a> {
    pub exports: &'a mut Vec<GlobalId>,
    pub versions: &'a mut FxHashMap<GlobalId, (Vec<u8>, bool)>,
    pub global_flags: &'a mut Vec<u8>,
    pub preemptible: &'a mut GlobalSet,
    pub selection: &'a mut DynamicSelection,
    pub import_order: &'a mut Vec<GlobalId>,
}

/// Retained shapes keep their nodes. A full rescan instead restores the
/// resolution on which dependency selection and earlier scan proofs ran.
pub fn reset(state: &mut Resolution<'_>) {
    let Some(previous) = state.inherited_version_nodes.take() else {
        return;
    };
    for original in previous.originals {
        let global = &mut state.globals[original.global.index()];
        (global.def, global.rank, global.value) =
            (original.definition, original.rank, original.value);
        match state
            .script_symbols
            .binary_search_by_key(&original.global, |symbol| symbol.global)
        {
            Ok(at) => match original.script_symbol {
                Some(symbol) => state.script_symbols[at] = symbol,
                None => {
                    state.script_symbols.remove(at);
                }
            },
            Err(at) => {
                if let Some(symbol) = original.script_symbol {
                    state.script_symbols.insert(at, symbol);
                }
            }
        }
    }
    while state.globals.len() > previous.base_globals {
        let id = state.globals.len() as u32 - 1;
        let global = state.globals.pop().expect("appended node global");
        let confirm = name_confirm(state.name_hash_keys, global.name);
        let shard = &mut state.shards[shard_of_hash(name_hash(global.name))];
        if let Ok(entry) = shard.find_entry(confirm, |entry| entry.global_index() == id) {
            entry.remove();
        }
    }
}

#[cold]
fn append<'link>(
    storage: &'link LinkStorage,
    state: &mut Resolution<'link>,
    files: &[FileRef],
    tables: NodeTables<'_>,
) -> Result<()> {
    let NodeTables {
        exports,
        versions,
        global_flags,
        preemptible,
        selection,
        import_order,
    } = tables;
    let markers: FxHashSet<_> = state.start_stop_defined.iter().copied().collect();
    let exported: FxHashSet<_> = exports.iter().copied().collect();
    let mut required: Vec<_> = versions
        .iter()
        .filter(|(id, _)| markers.contains(id) && exported.contains(id))
        .map(|(&id, (name, _))| (id, name.clone()))
        .collect();
    required.sort_unstable();
    let mut seen = FxHashSet::default();
    let mut nodes = Vec::new();
    let base_globals = state.globals.len();
    let mut originals = Vec::new();
    storage.with_arena(|arena| -> Result<()> {
        for (_, version) in required {
            if !seen.insert(version.clone()) {
                continue;
            }
            let name = arena.aligned_copy(&version);
            let id = intern_extra(
                &mut state.shards,
                &mut state.globals,
                state.name_hash_keys,
                name,
            );
            if id.index() < base_globals {
                let global = &state.globals[id.index()];
                originals.push(NodeOriginal {
                    global: id,
                    definition: global.def,
                    rank: global.rank,
                    value: global.value,
                    script_symbol: state.script_symbol(id).copied(),
                });
            }
            let global = &mut state.globals[id.index()];
            let mut borrowed = JustSymbol::version_node();
            if global.rank < RANK_STRONG
                && let Definition::Section(reference) = global.def
            {
                borrowed.size =
                    files[reference.file.index()].symbols[reference.sym.index()].st_size;
            }
            if let Some(error) = bind_just_symbol(global, &borrowed, files, true) {
                return Err(message(
                    error.replace("a --just-symbols file", "an inherited version node"),
                ));
            }
            if let Definition::Section(reference) = global.def {
                let symbol = &files[reference.file.index()].symbols[reference.sym.index()];
                if symbol.is_abs() {
                    global.def = Definition::Absolute {
                        value: 0,
                        size: symbol.st_size,
                        sym_type: STT_OBJECT,
                        version_name: true,
                    };
                }
            }
            // Explicit CLI/script assignments retain their values.
            if let Definition::Absolute {
                sym_type,
                version_name,
                ..
            } = &mut global.def
            {
                *sym_type = STT_OBJECT;
                *version_name = true;
            }
            if matches!(global.def, Definition::LinkerDefined) {
                let record = ScriptSymbol {
                    global: id,
                    sym_type: STT_OBJECT,
                    section: ScriptSection::Evaluated,
                    alias: None,
                };
                match state
                    .script_symbols
                    .binary_search_by_key(&id, |symbol| symbol.global)
                {
                    Ok(at) => state.script_symbols[at].sym_type = STT_OBJECT,
                    Err(at) => state.script_symbols.insert(at, record),
                }
            }
            if !exported.contains(&id) {
                exports.push(id);
            }
            versions.insert(id, (version, true));
            nodes.push(id);
        }
        Ok(())
    })?;
    global_flags.resize(state.globals.len(), 0);
    if let GlobalSet::Dense(flags) = preemptible
        && flags.len() < state.globals.len()
    {
        *flags = flags
            .iter()
            .copied()
            .chain(std::iter::repeat_n(0, state.globals.len() - flags.len()))
            .collect();
    }
    if !nodes.is_empty() {
        nodes.sort_unstable();
        state.inherited_version_nodes = Some(Box::new(InheritedVersionNodes {
            base_globals,
            originals,
            nodes: nodes.clone(),
        }));
        let nodes: FxHashSet<_> = nodes.into_iter().collect();
        import_order.retain(|id| !nodes.contains(id));
        selection
            .participating_naked
            .retain(|id| !nodes.contains(id));
        selection
            .effective_dynamic
            .retain(|id, _| !nodes.contains(id));
        for id in nodes {
            global_flags[id.index()] =
                bald_reloc_scan::GF_RELAXABLE | bald_reloc_scan::GF_STATIC_SIZE;
            match preemptible {
                GlobalSet::Sparse(set) => {
                    set.remove(&id);
                }
                GlobalSet::Dense(flags) => std::sync::Arc::make_mut(flags)[id.index()] = 0,
            }
        }
    }
    Ok(())
}
