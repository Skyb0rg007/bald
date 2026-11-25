//! Archive members a full link would no longer pull in. A patch keeps
//! every member the image holds, which is harmless for code and data
//! nothing reaches; but a full link without the member also lacks its
//! exports and other directives, its static initializers and its TLS
//! callbacks, so a patch must not keep one that has them.
use bald_coff::CoffObject;
use bald_pe_incr_model::{FIXED_RUN, Resolved};
use bald_pe_incr_refs::policy::refers;
use bald_pe_incr_state::state::{PATCHED, State, name_key};
use rustc_hash::FxHashSet;

/// Why the patch must link in full: a name only the patch's objects
/// referred to, which they no longer refer to, is an archive member's,
/// and some member of the image has effects beyond its code and data
/// (any member may be the one that alone pulls such a member in).
pub fn dropped(
    state: &State,
    objects: &[(usize, CoffObject<'_>)],
    managed_import: impl Fn(u128) -> bool,
) -> Option<String> {
    let mut in_patch = vec![0u64; state.objects.len().div_ceil(64)];
    for &(index, _) in objects {
        if let Some(word) = in_patch.get_mut(index / 64) {
            *word |= 1 << (index % 64);
        }
    }
    let patched = |object: u32| in_patch.get(object as usize / 64).is_some_and(|word| word >> (object % 64) & 1 == 1);
    // What an object the patch or an earlier one laid out refers to is in
    // `referenced` (`outside`), not the full link's record.
    let gone = |object: u32| patched(object) || state.superseded(object);
    // The names patched objects referred to: those the full link recorded
    // few referrers for (one pass, as the patch's objects are few), and
    // those patches recorded since.
    let mut candidates = Vec::new();
    for (at, &object) in state.referencer_objects.iter().enumerate() {
        if patched(object) {
            let entry = state.referencers.partition_point(|r| r.1 as usize <= at) - 1;
            if candidates.last() != Some(&entry) {
                candidates.push(entry);
            }
        }
    }
    let now: FxHashSet<u128> = objects
        .iter()
        .flat_map(|(_, object)| {
            object
                .symbols
                .iter()
                .filter(|s| {
                    (s.section_number == 0 && s.storage_class != bald_coff_types::IMAGE_SYM_CLASS_STATIC)
                        || refers(object, s)
                })
                .map(|s| name_key(object.symbol_name(s)))
        })
        .collect();
    let mut keys: Vec<u128> =
        candidates.iter().map(|&entry| state.names.at(state.referencers[entry].0 as usize).0).collect();
    keys.extend((state.referenced.iter()).filter(|r| patched(r.1) && r.0 != PATCHED).map(|r| r.0));
    let outside = |key: u128| {
        let start = state.referenced.partition_point(|r| r.0 < key);
        (state.referenced[start..].iter()).take_while(|r| r.0 == key).any(|r| !patched(r.1))
    };
    // Whether a patched object referred to the name before, as an earlier
    // patch recorded.
    let referred = |key: u128| {
        let start = state.referenced.partition_point(|r| r.0 < key);
        (state.referenced[start..].iter()).take_while(|r| r.0 == key).any(|r| patched(r.1))
    };
    // A member that exports what it defines: its own exports make its names
    // roots, so only its recorded users, and the objects patches laid out,
    // say whether a full link pulls it.
    for (object, names, users) in &state.exporters {
        let Some(users) = users else { continue };
        if (users.iter().any(|&user| patched(user)) || names.iter().any(|&key| referred(key)))
            && users.iter().all(|&user| gone(user))
            && !names.iter().any(|&key| now.contains(&key) || outside(key))
        {
            return Some(format!(
                "{} would no longer be pulled in, nor its exports made",
                state.objects[*object as usize].name
            ));
        }
    }
    if keys.is_empty() {
        return None;
    }
    let member = |index: usize| {
        let name = &state.objects[index].name;
        state.archives.iter().any(|(path, _)| {
            name.strip_prefix(path.as_str()).is_some_and(|rest| rest.starts_with('(') && rest.ends_with(')'))
        })
    };
    let unreferenced = |key: u128| {
        if now.contains(&key) || outside(key) {
            return false;
        }
        let Ok(at) = state.names.search(key) else {
            return true;
        };
        let used = (state.used.get(at / 64)).is_none_or(|word| word >> (at % 64) & 1 == 1);
        match state.referencers.binary_search_by_key(&(at as u32), |r| r.0) {
            Ok(i) => {
                let end = (state.referencers.get(i + 1)).map_or(state.referencer_objects.len(), |next| next.1 as usize);
                state.referencer_objects[state.referencers[i].1 as usize..end].iter().all(|&object| gone(object))
            }
            // Many users, or a root: still used.
            Err(_) => !used,
        }
    };
    // An import nothing refers to any more: a full link would not import
    // it (nor make its thunk, or a local import's pointer). The patch keeps
    // it, as it keeps code nothing reaches, while its DLL has other imports
    // that are still used: the loader then loads the same DLLs, and binding
    // one more of their exports does nothing else. Without one, a full link
    // would not load the DLL at all, nor run its initialization.
    let local = |key: u128| (state.local_imports).binary_search(&(key, u32::MAX)).is_ok();
    // The imports still referred to, by spec, and the DLLs they load.
    let live = std::cell::OnceCell::new();
    let live = || {
        live.get_or_init(|| {
            let specs: FxHashSet<u32> = (state.importable.names.iter())
                .filter(|(key, _)| !unreferenced(*key))
                .map(|(_, entry)| entry >> 1)
                .collect();
            let dlls: FxHashSet<Vec<u8>> = (specs.iter())
                .filter_map(|&spec| state.importable.specs.get(spec as usize))
                .map(|spec| spec.dll.to_ascii_lowercase())
                .collect();
            (specs, dlls)
        })
    };
    let retired = keys.iter().find_map(|&key| {
        let local = local(key);
        if !(matches!(state.resolve_key(key), Some(Resolved::Address(_))) || local)
            || !unreferenced(key)
            || managed_import(key)
        {
            return None;
        }
        if local {
            return Some("a local import would no longer be referenced");
        }
        // A function thunk and its __imp_ cell name the same loader import.
        // Changing how a source calls it does not retire that import.
        let alias = state
            .importable
            .names
            .binary_search_by_key(&key, |entry| entry.0)
            .ok()
            .map(|at| state.importable.names[at].1 >> 1);
        let Some(spec) = alias else {
            return Some("an import would no longer be referenced");
        };
        let (specs, dlls) = live();
        let loaded = (state.importable.specs.get(spec as usize))
            .is_some_and(|spec| dlls.contains(&spec.dll.to_ascii_lowercase()));
        (!specs.contains(&spec) && !loaded).then_some("the last import from a DLL would no longer be referenced")
    });
    if let Some(reason) = retired {
        return Some(reason.into());
    }
    // Whether the name's definer was its only user: a member's own use,
    // such as of a string literal's COMDAT, never pulled the member in.
    let self_only = |key: u128, owner: u32| {
        let start = state.referenced.partition_point(|r| r.0 < key);
        let patched_users = (state.referenced[start..].iter()).take_while(|r| r.0 == key).map(|r| r.1);
        let full_link_users = state.names.search(key).ok().map(|at| {
            match state.referencers.binary_search_by_key(&(at as u32), |r| r.0) {
                Ok(i) => {
                    let end =
                        (state.referencers.get(i + 1)).map_or(state.referencer_objects.len(), |next| next.1 as usize);
                    Some(state.referencer_objects[state.referencers[i].1 as usize..end].to_vec())
                }
                // Many users or a root, or the full link's users are unknown.
                Err(_) => None,
            }
        });
        let Some(Some(full_link_users)) = full_link_users.or(Some(Some(Vec::new()))) else {
            return false;
        };
        full_link_users
            .into_iter()
            .filter(|&user| !state.superseded(user))
            .chain(patched_users)
            .all(|user| user == owner)
    };
    // Most names something else still refers to; only the rest need their
    // definer looked up.
    let owner = keys.into_iter().find_map(|key| {
        if !unreferenced(key) {
            return None;
        }
        let Some(Resolved::Defined { rva, .. }) = state.resolve_key(key) else {
            return None;
        };
        let owner = state.owner_of(rva)?;
        (member(owner) && !self_only(key, owner as u32)).then_some(owner)
    })?;
    let effects = (0..state.objects.len()).any(|index| {
        let object = &state.objects[index];
        member(index)
            && (object.has_directives
                || object.ranges.iter().any(|r| r.0 & FIXED_RUN != 0)
                || object
                    .detail
                    .iter()
                    .flat_map(|d| &d.sections)
                    .any(|s| bald_pe_incr_model::keys::fixed_position(&s.key)))
    });
    effects.then(|| {
        format!(
            "{} may no longer be needed, and a member's directives, initializers or TLS callbacks would go with it",
            state.objects[owner].name
        )
    })
}
