//! Assignment policy for output descriptions rejected by ONLY_IF constraints.
pub mod metadata;
use bald_elf_types::{STB_GLOBAL, STB_LOCAL, STB_WEAK};
use bald_input_types::{DsoId, FileRef, SymbolValue};
use bald_resolve_shards::ResolveMid;
use bald_resolve_types::{
    Definition, DynamicSource, RANK_STRONG, RANK_UNDEF, RejectedSymbol, Resolution, StrongReference,
};
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::FxHashMap;

#[cold]
#[inline(never)]
pub fn capture(script: &Sections, mid: &ResolveMid<'_>) -> Vec<(Vec<u8>, RejectedSymbol)> {
    if !script
        .commands()
        .iter()
        .enumerate()
        .any(|(i, _)| script.dropped(i))
    {
        return Vec::new();
    }
    capture_where(script, |i| script.dropped(i), |name| snapshot(mid, name))
}

#[cold]
pub fn capture_potential(
    script: &Sections,
    mid: &ResolveMid<'_>,
) -> Vec<(Vec<u8>, RejectedSymbol)> {
    capture_where(
        script,
        |i| matches!(&script.commands()[i], Command::Output(output) if output.only_if_write.is_some()),
        |name| snapshot(mid, name),
    )
}

#[cold]
pub fn retain_actual(script: &Sections, resolution: &mut Resolution<'_>) {
    let names = capture_where(
        script,
        |i| script.dropped(i),
        |name| {
            resolution
                .lookup_idx(name)
                .and_then(|id| resolution.rejected_symbols.get(&id))
                .copied()
                .map(|mut original| {
                    if matches!(original.original, Some(Definition::Common { .. }))
                        && let Some(id) = resolution.lookup_idx(name)
                        && matches!(
                            resolution.globals[id.index()].def,
                            Definition::Common { .. } | Definition::DiscardedCommon { .. }
                        )
                    {
                        original.original = Some(resolution.globals[id.index()].def);
                    }
                    original
                })
                .unwrap_or_default()
        },
    );
    for id in resolution.rejected_symbols.keys() {
        let global = &mut resolution.globals[id.index()];
        if matches!(
            global.def,
            Definition::Common { .. } | Definition::DiscardedCommon { .. }
        ) {
            global.def = Definition::LinkerDefined;
            global.rank = RANK_STRONG;
        }
    }
    resolution.rejected_symbols = Default::default();
    install(names, resolution);
}

fn snapshot(mid: &ResolveMid<'_>, name: &[u8]) -> RejectedSymbol {
    bald_resolve_shard_state::lookup_global(mid.name_hash_keys, &mid.shard_out, name)
        .map(|g| RejectedSymbol {
            original: Some(g.def),
            hidden: false,
            original_rank: g.rank,
            original_visibility: g.visibility(),
        })
        .unwrap_or_default()
}

fn capture_where(
    script: &Sections,
    dropped: impl Fn(usize) -> bool,
    original: impl Fn(&[u8]) -> RejectedSymbol,
) -> Vec<(Vec<u8>, RejectedSymbol)> {
    let mut names = FxHashMap::default();
    for (i, command) in script.commands().iter().enumerate() {
        let (top, body): (Option<&bald_script_expr::Assign>, &[SecCommand]) = match command {
            Command::Assign(a) => (Some(a), &[]),
            Command::Output(o) => (None, &o.body),
            Command::Discard(_) | Command::Assert(..) => (None, &[]),
        };
        for a in top.into_iter().chain(body.iter().filter_map(|c| match c {
            SecCommand::Assign(a) => Some(a),
            SecCommand::Input(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
        })) {
            if a.is_dot() {
                continue;
            }
            if dropped(i) {
                names.insert(
                    a.name.as_bytes().to_vec(),
                    RejectedSymbol {
                        hidden: a.hidden,
                        ..original(a.name.as_bytes())
                    },
                );
            } else if !a.provide {
                names.remove(a.name.as_bytes());
            }
        }
    }
    names.into_iter().collect()
}

pub fn install(names: Vec<(Vec<u8>, RejectedSymbol)>, resolution: &mut Resolution<'_>) {
    for (name, original) in names {
        if let Some(id) = resolution.lookup_idx(&name)
            && matches!(
                resolution.globals[id.index()].def,
                Definition::LinkerDefined
            )
        {
            resolution.rejected_symbols.insert(id, original);
        }
    }
}

/// Preserve earlier CLI definitions for the conditional body's fallback.
pub fn install_potential(names: Vec<(Vec<u8>, RejectedSymbol)>, resolution: &mut Resolution<'_>) {
    for (name, mut original) in names {
        if let Some(id) = resolution.lookup_idx(&name)
            && matches!(
                resolution.globals[id.index()].def,
                Definition::LinkerDefined
            )
        {
            if let Some(&definition) = resolution.original_script_defs.get(&id) {
                original.original = Some(definition);
                if matches!(definition, Definition::Absolute { .. }) {
                    original.original_rank = RANK_STRONG;
                }
            }
            resolution.rejected_symbols.insert(id, original);
        }
    }
}

/// COMMON inputs exist while LLD marks and tests a conditional description.
pub fn prepare_common(resolution: &mut Resolution<'_>) {
    for (&id, original) in &*resolution.rejected_symbols {
        if let Some(definition @ Definition::Common { .. }) = original.original {
            resolution.globals[id.index()].def = definition;
            resolution.has_common = true;
        }
    }
}

/// LLD drops a rejected late body's assignments as well as its section list.
pub fn restore_late(
    resolution: &mut Resolution<'_>,
    dsos: &[bald_dynamic::SharedObject<'_>],
    shared: bool,
) {
    for (&id, original) in &*resolution.rejected_symbols {
        let global = &mut resolution.globals[id.index()];
        global.def = original.original.unwrap_or(Definition::WeakUndef);
        global.rank = original.original_rank;
        global.visibility = original.original_visibility;
        global.value = SymbolValue::ZERO;
        if matches!(global.def, Definition::Common { .. }) {
            resolution.has_common = true;
        }
        if global.rank != RANK_UNDEF {
            continue;
        }
        // The script override prevented the ordinary DSO classification.
        if global.visibility() == 0
            && matches!(
                global.def,
                Definition::WeakUndef | Definition::DeferredUndef
            )
        {
            let weak = global.strong_ref.is_none();
            if let Some((source, symbol)) = dsos
                .iter()
                .enumerate()
                .find_map(|(i, d)| d.definition(global.name).map(|s| (i, s)))
            {
                global.def = Definition::Dynamic {
                    source: DynamicSource::provider(DsoId::from_usize_unchecked(source)),
                    sym_type: symbol.import_type(),
                    size: symbol.size,
                    weak,
                };
            } else if shared {
                global.def = Definition::Dynamic {
                    source: DynamicSource::UNRESOLVED,
                    sym_type: global.undef_type,
                    size: 0,
                    weak,
                };
            }
            if matches!(global.def, Definition::Dynamic { .. })
                && matches!(global.strong_ref, Some(StrongReference::File(_)))
            {
                resolution.strong_dynamic_references.push(id);
            }
        }
        if matches!(global.def, Definition::DeferredUndef) {
            global.def = Definition::WeakUndef;
        }
    }
}

pub fn binding(original: &RejectedSymbol, files: &[FileRef<'_>], strong: bool) -> u8 {
    if original.hidden {
        return STB_LOCAL;
    }
    let weak = match original.original {
        Some(Definition::WeakUndef) => !strong,
        Some(Definition::Dynamic { weak: true, .. }) => true,
        Some(Definition::Section(r)) => {
            files[r.file.index()].symbols[r.sym.index()].binding() == STB_WEAK
        }
        _ => false,
    };
    if weak { STB_WEAK } else { STB_GLOBAL }
}

/// Evaluate rejected descriptions without emitting or consuming their inputs.
#[cold]
#[inline(never)]
pub fn walk(
    body: &[SecCommand],
    mut dot: u64,
    provided: &rustc_hash::FxHashSet<bald_script_expr::AssignId>,
    mut evaluate: impl FnMut(&SecCommand, u64) -> anyhow::Result<()>,
) -> anyhow::Result<u64> {
    for command in body {
        match command {
            SecCommand::Assign(a) if a.is_dot() => {
                anyhow::bail!("linker script: invalid assignment to location counter")
            }
            SecCommand::Assign(a) if a.provide && !provided.contains(&a.id) => {}
            SecCommand::Assign(_) => evaluate(command, dot)?,
            SecCommand::Data(d) => {
                evaluate(command, dot)?;
                dot = dot.checked_add(u64::from(d.size)).ok_or_else(|| {
                    anyhow::anyhow!("linker script: rejected section counter overflows u64")
                })?;
            }
            SecCommand::Input(_) | SecCommand::Fill(_) => {}
        }
    }
    Ok(dot)
}

/// Only instantiated assignments can contribute fixed values to relocation policy.
#[cold]
#[inline(never)]
pub fn extend_absolute<'a>(
    script: &'a Sections,
    resolution: &Resolution<'_>,
    assigned: &mut FxHashMap<&'a [u8], &'a bald_script_expr::Expr>,
) -> rustc_hash::FxHashSet<&'a [u8]> {
    let mut names = rustc_hash::FxHashSet::default();
    for (index, command) in script.commands().iter().enumerate() {
        if !script.dropped(index) {
            continue;
        }
        let Command::Output(output) = command else {
            continue;
        };
        for item in &output.body {
            let SecCommand::Assign(a) = item else {
                continue;
            };
            if resolution
                .lookup_idx(a.name.as_bytes())
                .is_some_and(|id| resolution.rejected_symbols.contains_key(&id))
            {
                if a.expr.has_absolute() {
                    assigned.insert(&a.name, &a.expr);
                    names.insert(a.name.as_bytes());
                } else {
                    assigned.remove(a.name.as_bytes());
                    names.remove(a.name.as_bytes());
                }
            }
        }
    }
    names
}
