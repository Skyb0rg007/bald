//! Archive members a re-placing patch pulls in, as a full link would: the
//! first definer, in link order, of each name the changed objects need
//! that nothing in the image defines, and of each name a changed object
//! gave up that something else still uses. `drop` finds members a full
//! link would no longer pull in.
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use bald_pe_incr_model::Pinned;
use bald_pe_incr_state::state::{State, name_key};
use rustc_hash::{FxHashMap, FxHashSet};
pub mod source;
/// Unplaced state for a new physical owner; admission is proved by the caller.
pub fn fresh_owner(name: String, digest: [u8; 16]) -> bald_pe_incr_model::ObjectState {
    bald_pe_incr_model::ObjectState {
        name,
        digest,
        invariants: 0,
        discarded_comdats: 0,
        has_directives: false,
        private_weak: false,
        section_flags: Default::default(),
        detail: Some(bald_pe_incr_model::ObjectDetail {
            sections: Vec::new(),
            pinned: Vec::new(),
            pdb_state: Vec::new(),
        }),
        ranges: Vec::new(),
    }
}

/// A proved append receives a fresh physical owner slot; no old slot is reused.
pub fn append<'d>(
    owners: &mut Vec<bald_pe_incr_model::ObjectState>,
    objects: &mut Vec<(usize, CoffObject<'d>)>,
    name: String,
    body: &'d [u8],
) -> Result<(), String> {
    let object =
        CoffObject::parse(name.clone(), body).map_err(|_| "a member to pull in does not parse")?;
    if has_directives(&object) {
        return Err(format!("{name} would be pulled in with directives"));
    }
    let digest = bald_pe_write_plan::coff_content_digest(&object);
    owners.push(fresh_owner(name, digest));
    objects.push((owners.len() - 1, object));
    Ok(())
}

pub mod drop;
pub mod provide;

/// Names changed objects gave up that something else still uses, outside
/// COMDATs (which keep their old copy): another object must define them
/// now. Then the shared COMDATs they gave up that something else uses:
/// each old copy stands for another object's (`provide`).
pub fn given_up(
    state: &State,
    objects: &[(usize, CoffObject<'_>)],
) -> (FxHashMap<u128, Pinned>, Vec<Pinned>) {
    let mut out = FxHashMap::default();
    let mut comdats = Vec::new();
    for (index, object) in objects {
        let Some(detail) = &state.objects[*index].detail else {
            continue;
        };
        let defined = defined_keys(object);
        for pin in &detail.pinned {
            if defined.contains(&pin.key) || state.movable(pin.key) {
                continue;
            }
            let comdat = state
                .slot_of(detail, pin.rva)
                .is_some_and(|s| bald_pe_incr_model::keys::shared(&s.key));
            if comdat {
                comdats.push(pin.clone());
            } else {
                out.insert(pin.key, pin.clone());
            }
        }
    }
    (out, comdats)
}

/// The slot each given-up name had in the object that gave it up: (old
/// address, output, offset, capacity). Data its new owner places there
/// keeps its address.
pub fn vacated(
    state: &State,
    objects: &[(usize, CoffObject<'_>)],
    given_up: &FxHashMap<u128, Pinned>,
) -> Vec<(u64, u32, u64, u64)> {
    let mut out = Vec::new();
    for (key, pin) in given_up {
        let slot = objects.iter().find_map(|(index, _)| {
            let detail = state.objects[*index].detail.as_ref()?;
            detail.pinned.iter().any(|p| p.key == *key).then_some(())?;
            state.slot_of(detail, pin.rva)
        });
        if let Some(s) = slot {
            out.push((pin.rva, s.out, s.off, s.capacity));
        }
    }
    out
}

pub(crate) fn defined_keys(object: &CoffObject<'_>) -> FxHashSet<u128> {
    object
        .symbols
        .iter()
        .filter(|s| s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && s.section_number > 0)
        .map(|s| name_key(object.symbol_name(s)))
        .collect()
}

/// Whether anything needs pulling in: a name the objects need that nothing
/// defines, or a given-up name no object defines now.
pub fn needed(
    state: &State,
    objects: &[(usize, CoffObject<'_>)],
    given_up: &FxHashMap<u128, Pinned>,
) -> bool {
    !needed_keys(state, objects, given_up).is_empty()
}

fn needed_keys(
    state: &State,
    objects: &[(usize, CoffObject<'_>)],
    given_up: &FxHashMap<u128, Pinned>,
) -> FxHashSet<u128> {
    let defined: FxHashSet<u128> = objects.iter().flat_map(|(_, o)| defined_keys(o)).collect();
    let importable = |key: u128| {
        state
            .importable
            .names
            .binary_search_by_key(&key, |e| e.0)
            .is_ok()
    };
    let mut needed: FxHashSet<u128> = given_up
        .keys()
        .copied()
        .filter(|key| !defined.contains(key))
        .collect();
    for (_, object) in objects {
        for symbol in &object.symbols {
            // Undefined externals (not commons, not weak) the link must resolve.
            if symbol.section_number != 0
                || symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL
                || symbol.value != 0
            {
                continue;
            }
            let key = name_key(object.symbol_name(symbol));
            let unresolved = state.resolve_key(key).is_none() || state.weak_default(key);
            if unresolved && !defined.contains(&key) && !importable(key) {
                needed.insert(key);
            }
        }
    }
    needed
}

/// The members to pull in next: (object name, bytes). `archives` are the
/// link's archives in link order, parsed.
pub fn next<'a>(
    state: &State,
    archives: &[(&str, bald_coff_archive::Archive<'a>)],
    objects: &[(usize, CoffObject<'_>)],
    given_up: &FxHashMap<u128, Pinned>,
    inputs: &'a source::Inputs,
) -> Result<Vec<(String, &'a [u8])>, String> {
    let needed = needed_keys(state, objects, given_up);
    if needed.is_empty() {
        return Ok(Vec::new());
    }
    let linked: FxHashSet<&str> = state.objects.iter().map(|o| o.name.as_str()).collect();
    let mut found = FxHashSet::default();
    let mut pulls = Vec::new();
    for (path, archive) in archives {
        for &(name, offset) in &archive.index {
            let key = name_key(name);
            if !needed.contains(&key) || !found.insert(key) {
                continue;
            }
            // The member's definition would replace the weak default every
            // other reference is bound to.
            if state.weak_default(key) {
                return Err(format!(
                    "{path} would add a member that overrides a weak external's default"
                ));
            }
            let at = archive
                .members
                .binary_search_by_key(&offset, |(offset, _)| *offset)
                .map_err(|_| format!("{path}'s index names a missing member"))?;
            let member = &archive.names[at];
            if member.is_empty() {
                return Err(format!("{path} would add a member that shares its name"));
            }
            let external = match archive.members[at].1 {
                bald_coff_archive::Member::Thin(member) => Some(
                    std::path::Path::new(path)
                        .parent()
                        .unwrap_or_else(|| std::path::Path::new("."))
                        .join(member),
                ),
                _ => None,
            };
            let object = if let Some(pathname) = &external {
                format!("{path}({})", pathname.display())
            } else {
                format!("{path}({member})")
            };
            if linked.contains(object.as_str()) || pulls.iter().any(|(n, _)| *n == object) {
                continue;
            }
            let body = match archive.members[at].1 {
                bald_coff_archive::Member::Coff(body) => body,
                bald_coff_archive::Member::Thin(_) => inputs.read(
                    external
                        .as_ref()
                        .and_then(|p| p.to_str())
                        .ok_or("thin member path is not UTF-8")?,
                )?,
                bald_coff_archive::Member::Import(_) => continue,
                _ => return Err(format!("{path} would add a member a patch cannot place")),
            };
            if body.starts_with(b"BC\xC0\xDE") || body.starts_with(&[0xDE, 0xC0, 0x17, 0x0B]) {
                return Err(format!(
                    "{path} would add bitcode requiring the LTO frontend"
                ));
            }
            pulls.push((object, body));
        }
    }
    Ok(pulls)
}

/// The names the changed objects newly refer to that the image resolves.
/// lld-link and GNU ld queue a library's member for a name still undefined
/// when they read the library, even if an object later on the command line
/// defines it, so such a reference can pull a member (`shadowed`).
pub fn new_references(state: &State, objects: &[(usize, CoffObject<'_>)]) -> FxHashSet<u128> {
    let mut out = FxHashSet::default();
    for (index, object) in objects {
        for symbol in &object.symbols {
            if symbol.section_number != 0
                || symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL
                || symbol.value != 0
            {
                continue;
            }
            let key = name_key(object.symbol_name(symbol));
            // A weak external's default is `needed`'s to handle.
            if state.resolve_key(key).is_none() || state.weak_default(key) || out.contains(&key) {
                continue;
            }
            let known = bald_pe_incr_live_users::users(state, key)
                .is_some_and(|users| users.objects.contains(&(*index as u32)));
            if !known {
                out.insert(key);
            }
        }
    }
    out
}

/// Why a patch must link in full: a library's first definer of a name in
/// `keys` is a member the image lacks, which a full link may pull in.
pub fn shadowed(
    state: &State,
    archives: &[(&str, bald_coff_archive::Archive<'_>)],
    keys: &FxHashSet<u128>,
) -> Option<String> {
    if keys.is_empty() {
        return None;
    }
    let linked: FxHashSet<&str> = state.objects.iter().map(|o| o.name.as_str()).collect();
    let mut found = FxHashSet::default();
    for (path, archive) in archives {
        for &(name, offset) in &archive.index {
            let key = name_key(name);
            if !keys.contains(&key) || !found.insert(key) {
                continue;
            }
            let Ok(at) = archive
                .members
                .binary_search_by_key(&offset, |(offset, _)| *offset)
            else {
                return Some(format!("{path}'s index names a missing member"));
            };
            if matches!(archive.members[at].1, bald_coff_archive::Member::Import(_)) {
                continue;
            }
            let object = format!("{path}({})", archive.names[at]);
            if !linked.contains(object.as_str()) {
                return Some(format!(
                    "a new reference may pull {object} in for a name an object defines"
                ));
            }
        }
    }
    None
}

/// Whether a member to pull in has directives a patch cannot follow.
pub fn has_directives(object: &CoffObject<'_>) -> bool {
    (0..object.sections.len()).any(|si| {
        object.section_name_at(si) == b".drectve"
            && !object
                .section_data(&object.sections[si])
                .iter()
                .all(|b| b.is_ascii_whitespace() || *b == 0)
    })
}
