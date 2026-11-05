//! A sufficient, order-independent proof that every retained member still loads.
//!
//! Run only after a demand disappears. Read symbol tables, not bodies or
//! relocations; ambiguous providers cannot certify an edge. Unlike reference
//! counts, traversal from loose inputs and command roots cannot root a cycle.
use bald_fast_relink_plan::ForeignChanges;
use bald_input_load::InputContext;
use bald_macho_incr_state::{GlobalState, StateView};
use bald_macho_patch_snapshot::Snapshot;
use rustc_hash::FxHashMap;

/// Who defines a name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Provider {
    /// Exactly one retained member, by state object index.
    One(usize),
    /// Several retained members.
    Several,
    /// At least one unused member.
    Unselected,
}

pub type Inputs<'a, 'link> = (&'a InputContext<'link>, &'a Snapshot, &'a ForeignChanges, &'a [(String, String)]);

pub fn retained(
    state: &StateView<'_>,
    (context, snapshot, changes, renamed): Inputs<'_, '_>,
    required: &dyn Fn(&str) -> bool,
) -> Option<()> {
    // Membership alone cannot certify the winning copy if extraction order
    // could change which of several weak definitions is first.
    if (0..state.global_count())
        .any(|index| state.global_at(index).flags & GlobalState::WEAK != 0 && state.weak_copy_counts(index).0 > 1)
    {
        return None;
    }
    let indices: FxHashMap<_, _> = (0..state.object_count()).map(|index| (state.object_name(index), index)).collect();
    if indices.len() != state.object_count() {
        return None;
    }
    let current: FxHashMap<_, _> = renamed.iter().map(|(old, new)| (old.as_str(), new.as_str())).collect();
    let previous: FxHashMap<_, _> = renamed.iter().map(|(old, new)| (new.as_str(), old.as_str())).collect();
    let mut graph = Graph {
        providers: FxHashMap::default(),
        refs: vec![Vec::new(); state.object_count()],
        seen: vec![false; state.object_count()],
        roots: Vec::new(),
    };
    for file in &snapshot.files {
        let path = current.get(file.path.as_str()).copied().unwrap_or(&file.path);
        let data = match changes.files.iter().find(|file| file.path == path) {
            Some(file) => file.data,
            None => bald_input_load::mmap_input(context, std::path::Path::new(path)).ok()?,
        };
        if file.archive {
            let name = context.storage().retain(path.to_owned());
            let members = bald_input_archive::parse_archive_at_path(
                context,
                name,
                std::path::Path::new(path),
                data,
                data.starts_with(bald_ar::THIN_MAGIC),
            )
            .ok()?;
            for member in members {
                let old = previous.get(member.name).copied().unwrap_or(member.name);
                graph.add(member.name, member.data, indices.get(old).copied())?;
            }
        } else {
            let index = *indices.get(file.path.as_str())?;
            graph.add(path, data, Some(index))?;
            graph.roots.push(index);
        }
    }
    // An ambiguous reference might select a previously unused member before
    // a retained member supplies the same name. Membership of old members
    // alone cannot certify the absence of that extra extraction (or error).
    if graph.refs.iter().flatten().any(|name| graph.providers.get(name) == Some(&Provider::Unselected)) {
        return None;
    }
    for (&name, &provider) in &graph.providers {
        if std::str::from_utf8(name).is_ok_and(required) {
            match provider {
                Provider::One(index) => graph.roots.push(index),
                Provider::Several => {}
                Provider::Unselected => return None,
            }
        }
    }
    let mut reached = vec![false; state.object_count()];
    while let Some(index) = graph.roots.pop() {
        if std::mem::replace(&mut reached[index], true) {
            continue;
        }
        for name in &graph.refs[index] {
            if let Some(&Provider::One(provider)) = graph.providers.get(name) {
                graph.roots.push(provider);
            }
        }
    }
    // Unknown loading modes (force_load, ObjC) need no special assumptions:
    // this proof succeeds only if all old members load even as lazy members.
    reached.into_iter().all(|reached| reached).then_some(())
}

struct Graph<'a> {
    // Only `Provider::One` can certify a retained edge.
    providers: FxHashMap<&'a [u8], Provider>,
    refs: Vec<Vec<&'a [u8]>>,
    seen: Vec<bool>,
    roots: Vec<usize>,
}

impl<'a> Graph<'a> {
    fn add(&mut self, name: &str, data: &'a [u8], index: Option<usize>) -> Option<()> {
        // Unusual layouts/autolink need a full replan, never a guessed edge.
        let symbols = bald_macho_input::archive::scan_archive_symbols(name, data).ok()??;
        for name in symbols.defined {
            self.providers
                .entry(name)
                .and_modify(|provider| {
                    *provider = match (*provider, index) {
                        (Provider::Unselected, _) | (_, None) => Provider::Unselected,
                        (Provider::One(_) | Provider::Several, Some(_)) => Provider::Several,
                    };
                })
                .or_insert(index.map_or(Provider::Unselected, Provider::One));
        }
        if let Some(index) = index {
            if std::mem::replace(&mut self.seen[index], true) {
                return None;
            }
            self.refs[index] = symbols.undefined;
        }
        Some(())
    }
}
