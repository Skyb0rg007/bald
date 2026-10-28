//! Assignment policy for output descriptions rejected by ONLY_IF constraints.
pub mod metadata;
use bald_elf_types::{STB_GLOBAL, STB_LOCAL, STB_WEAK};
use bald_input_types::FileRef;
use bald_resolve_shards::ResolveMid;
use bald_resolve_types::{Definition, RejectedSymbol, Resolution};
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
            if script.dropped(i) {
                names.insert(
                    a.name.as_bytes().to_vec(),
                    RejectedSymbol {
                        original: mid.lookup_def(a.name.as_bytes()).copied(),
                        hidden: a.hidden,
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
