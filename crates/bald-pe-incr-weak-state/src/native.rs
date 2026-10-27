use crate::{GroupInfo, Id, Roots, facts::Owner};
use bald_coff::CoffObject;
use bald_input_cache_state::CacheRead;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_source_state::Pending;
use bald_pe_incr_state::state::{State, name_key};
use bald_pe_incr_weak_frontier::source::{Candidate, Source};
use bald_pe_incr_weak_frontier::{Group, order};
use bald_relink_frontier::Frontier;
use bald_relink_reuse::Session;
use bald_relink_state_map::Tree;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
struct Updated {
    info: GroupInfo,
    previous: Candidate,
    current: Candidate,
}
pub struct Prepared {
    session: Arc<Session>,
    root: Id,
    roots: Roots,
    owners: Vec<(u128, Vec<u8>, BTreeSet<u128>)>,
    groups: BTreeMap<u128, Updated>,
}
/// Cold range reconstruction must not mistake an elected private alias for
/// a public definition that its declaration owner has stopped defining.
#[inline(always)]
pub fn seed_cold(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    cache: CacheRead<'_>,
) -> Result<(), String> {
    if state.binding_root == [0; 16]
        || !objects
            .iter()
            .any(|(oi, _)| state.objects[*oi].detail.is_none() && state.objects[*oi].private_weak)
    {
        return Ok(());
    }
    seed_cold_present(state, objects, cache)
}
#[inline(never)]
fn seed_cold_present(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    cache: CacheRead<'_>,
) -> Result<(), String> {
    let session = Session::open_proven(cache, "pe").ok_or("cold weak session is unavailable")?;
    let roots =
        Roots::open(&session, state.binding_root).ok_or("cold weak directory is unavailable")?;
    let owners = Tree::new(&session, roots.owners).ok_or("cold weak owners are unavailable")?;
    let groups = Tree::new(&session, roots.groups).ok_or("cold weak groups are unavailable")?;
    for (oi, _) in objects {
        if state.objects[*oi].detail.is_some() || !state.objects[*oi].private_weak {
            continue;
        }
        let bytes = owners
            .get(*oi as u128)
            .flatten()
            .ok_or("cold weak owner is absent")?;
        let owner = Owner::decode(&bytes).ok_or("cold weak owner is invalid")?;
        if owner.digest != state.objects[*oi].digest {
            return Err("cold weak owner is stale".into());
        }
        for declaration in owner.declarations {
            if !matches!(declaration.candidate.source, Source::Section { .. }) {
                continue;
            }
            let bytes = groups
                .get(declaration.key)
                .flatten()
                .ok_or("cold weak group is absent")?;
            let group = GroupInfo::decode(&bytes).ok_or("cold weak group is invalid")?;
            if group.strong {
                continue;
            }
            let value = state
                .resolve_key(declaration.key)
                .ok_or("cold weak binding is absent")?;
            state.add_weak(declaration.key, value);
        }
    }
    Ok(())
}
#[inline(always)]
pub fn selection(
    root: Id,
    proven: bool,
    archive_changed: bool,
    selected: Option<&bald_pe_incr_selection::Selected>,
) -> Result<(), String> {
    if root != [0; 16]
        && ((archive_changed && !proven) || selected.is_some_and(|s| s.has_imports()))
    {
        return Err("weak election needs its exact selected-input order and import scope".into());
    }
    Ok(())
}
#[inline(always)]
pub fn finish(
    plan: Option<Box<Prepared>>,
    state: &mut State<'_>,
    layouts: &[bald_pe_incr_place::place::Layout],
    objects: &[(usize, CoffObject<'_>)],
    aliases: &mut Vec<u128>,
    roots: &mut Vec<u128>,
) -> Result<(), String> {
    let Some(plan) = plan else {
        return Ok(());
    };
    finish_present(plan, state, layouts, objects, aliases, roots)
}
// Keep the large state out of the caller's stack frame when its plan is absent.
#[expect(
    clippy::boxed_local,
    reason = "unbox only in the outlined present-plan frame"
)]
#[inline(never)]
fn finish_present(
    plan: Box<Prepared>,
    state: &mut State<'_>,
    layouts: &[bald_pe_incr_place::place::Layout],
    objects: &[(usize, CoffObject<'_>)],
    aliases: &mut Vec<u128>,
    roots: &mut Vec<u128>,
) -> Result<(), String> {
    let changed = plan.apply(
        state,
        objects,
        layouts,
        layouts
            .iter()
            .flat_map(|l| {
                l.new_names
                    .iter()
                    .map(|(name, _, _, _)| name_key(name))
                    .chain(l.gone_names.iter().copied())
            })
            .chain(aliases.iter().copied())
            .chain(roots.iter().copied()),
    )?;
    roots.extend(changed.iter().copied());
    aliases.extend(bald_pe_incr_root_patch::aliases::update(
        state,
        changed.iter().copied(),
    )?);
    aliases.extend(changed);
    Ok(())
}
#[inline]
pub fn prepare(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    cache: CacheRead<'_>,
    pending: &mut Option<Pending>,
) -> Result<Option<Box<Prepared>>, String> {
    if state.binding_root == [0; 16] {
        return Ok(None);
    }
    prepare_present(state, objects, cache, pending).map(|plan| Some(Box::new(plan)))
}
#[inline(never)]
fn prepare_present(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    cache: CacheRead<'_>,
    pending: &mut Option<Pending>,
) -> Result<Prepared, String> {
    let session = Pending::ensure(cache, pending).ok_or("weak source session is unavailable")?;
    let roots =
        Roots::open(&session, state.binding_root).ok_or("weak source directory is unavailable")?;
    if roots.count > state.objects.len() {
        return Err("weak election input membership changed".into());
    }
    let owner_tree =
        Tree::new(&session, roots.owners).ok_or("weak owner directory is unavailable")?;
    let group_tree =
        Tree::new(&session, roots.groups).ok_or("weak group directory is unavailable")?;
    let strength = Tree::new(&session, roots.strength)
        .ok_or("weak public strength directory is unavailable")?;
    let mut owners = Vec::new();
    let mut declarations = BTreeMap::<u128, Vec<_>>::new();
    for (oi, object) in objects {
        let previous = owner_tree
            .get(*oi as u128)
            .ok_or("weak owner query failed")?;
        let old = match previous {
            Some(bytes) => {
                Some(Owner::decode(&bytes).ok_or("weak owner source proof is unreadable")?)
            }
            None => None,
        };
        if old
            .as_ref()
            .is_some_and(|old| old.digest != state.objects[*oi].digest)
        {
            return Err("weak owner source proof is stale".into());
        }
        if old.is_none() && *oi < roots.count {
            return Err("weak owner source proof is absent".into());
        }
        let next = Owner::parse(
            object,
            u32::try_from(*oi).map_err(|_| "weak owner exceeds u32")?,
            old.as_ref().map_or(*oi as u64, |old| old.rank),
        )
        .ok_or("weak fallback needs a different source placement proof")?;
        if old.is_none() && !next.declarations.is_empty() {
            return Err("new weak declarations need namespace proofs".into());
        }
        let empty = Owner {
            digest: [0; 16],
            fixed: next.fixed,
            masked: 0,
            public: Vec::new(),
            rank: next.rank,
            declarations: Vec::new(),
        };
        let old = old.as_ref().unwrap_or(&empty);
        if next.fixed != old.fixed || old.declarations.len() != next.declarations.len() {
            return Err("weak declarations changed".into());
        }
        let current_guard = bald_pe_incr_refs::policy::invariants_digest(object);
        if next.masked != old.masked && state.objects[*oi].invariants != current_guard {
            return Err("unproved non-weak fixed bindings or directives changed".into());
        }
        if !public_delta(&group_tree, &strength, &old.public, &next.public)
            .ok_or("weak public-source scope query failed")?
        {
            return Err("a competing public weak source changed".into());
        }
        for (prior, current) in old.declarations.iter().zip(&next.declarations) {
            if prior.key != current.key {
                return Err("weak declaration order changed".into());
            }
            declarations.entry(current.key).or_default().push((
                order(old.rank, prior.candidate.symbol),
                order(next.rank, current.candidate.symbol),
                prior.candidate,
                current.candidate,
            ));
        }
        owners.push((*oi as u128, next.encode(), next.sections()));
    }
    let mut groups = BTreeMap::new();
    for (key, changes) in declarations {
        let bytes = group_tree
            .get(key)
            .flatten()
            .ok_or("weak election group is absent")?;
        let mut info = GroupInfo::decode(&bytes).ok_or("weak election group is unreadable")?;
        if name_key(&info.name) != key {
            return Err("weak election spelling is not its key".into());
        }
        let mut group =
            Group::open(&session, info.root).ok_or("weak candidate pages are unavailable")?;
        let choose = |group: &Group<'_>| {
            group
                .selected(|key| match strength.get(key)??.as_ref() {
                    [0] => Some(false),
                    [1] => Some(true),
                    _ => None,
                })
                .flatten()
                .map(|row| row.1)
        };
        let previous = choose(&group).ok_or("prior weak election cannot be proved")?;
        for &(old_at, _, prior, _) in &changes {
            if group.get(old_at) != Some(Some(prior)) {
                return Err("weak candidate does not match its exact owner".into());
            }
        }
        for &(old_at, new_at, _, _) in &changes {
            if old_at != new_at {
                group
                    .set(old_at, None)
                    .ok_or("weak candidate retirement failed")?;
            }
        }
        for (old_at, new_at, _, current) in changes {
            if old_at != new_at && group.get(new_at) != Some(None) {
                return Err("weak ordinal collides with another provider".into());
            }
            group
                .set(new_at, Some(current))
                .ok_or("weak candidate update failed")?;
        }
        let current = choose(&group).ok_or("current weak election cannot be proved")?;
        info.root = group.root();
        groups.insert(
            key,
            Updated {
                info,
                previous,
                current,
            },
        );
    }
    drop((owner_tree, group_tree, strength));
    // Every fixed public source and declaration has proved. The only admitted
    // invariant changes are now independently authenticated private ABS values.
    for (oi, object) in objects {
        let info = bald_pe_incr_refs::policy::invariants(object);
        state.objects[*oi].invariants = info.digest;
        state.objects[*oi].private_weak = info.private_weak;
    }
    Ok(Prepared {
        session,
        root: state.binding_root,
        roots,
        owners,
        groups,
    })
}
impl Prepared {
    /// Current public fallback users, plus only groups whose owners changed.
    /// Inactive candidates never force scanning all groups sharing a spelling.
    pub fn apply(
        mut self,
        state: &mut State<'_>,
        objects: &[(usize, CoffObject<'_>)],
        layouts: &[bald_pe_incr_place::place::Layout],
        changed: impl Iterator<Item = u128>,
    ) -> Result<Vec<u128>, String> {
        let mut placements = Tree::new(&self.session, self.roots.placements)
            .ok_or("weak placement directory is absent")?;
        for (((oi, object), layout), (owner, _, sections)) in
            objects.iter().zip(layouts).zip(&self.owners)
        {
            if *owner != *oi as u128 {
                return Err("weak placement owner mismatch".into());
            }
            if sections.is_empty() {
                continue;
            }
            bald_pe_incr_weak_placement::update(
                &mut placements,
                state,
                *oi,
                object,
                layout,
                sections,
            )
            .ok_or("weak private placement update is unproved")?;
        }
        let mut active = Tree::new(&self.session, self.roots.active)
            .ok_or("active weak dependency directory is absent")?;
        let mut groups =
            Tree::new(&self.session, self.roots.groups).ok_or("weak groups are absent")?;
        let mut owners =
            Tree::new(&self.session, self.roots.owners).ok_or("weak owners are absent")?;
        let strength = Tree::new(&self.session, self.roots.strength)
            .ok_or("weak public strength is absent")?;
        let mut needed: BTreeSet<_> = self.groups.keys().copied().collect();
        let touched = changed.collect::<BTreeSet<_>>();
        for &key in &touched {
            let Some(bytes) = active.get(key).ok_or("weak dependency query failed")? else {
                continue;
            };
            let root = bytes
                .as_ref()
                .try_into()
                .map_err(|_| "weak dependency root is invalid")?;
            let frontier =
                Frontier::new(&self.session, root).ok_or("weak dependency frontier is absent")?;
            for (alias, value) in frontier.rows().ok_or("weak dependency rows are absent")? {
                if value.as_ref() != [1] {
                    return Err("weak dependency row is invalid".into());
                }
                needed.insert(alias);
            }
        }
        // Cache only affected managed keys, preserving declaration dependencies
        // for archive selection. Dirty users are already in this transaction.
        for &key in touched.iter().chain(needed.iter()) {
            if groups
                .get(key)
                .ok_or("weak user scope query failed")?
                .is_none()
            {
                continue;
            }
            let users = bald_pe_incr_weak_users::users(&self.session, self.roots.users, key)
                .filter(|users| users.iter().all(|oi| (*oi as usize) < state.objects.len()))
                .ok_or("materialized weak users are unproved")?;
            state
                .roots
                .as_mut()
                .ok_or("weak numeric uses need exact root coverage")?
                .numeric_users
                .get_or_insert_with(Default::default)
                .insert(key, users);
        }
        let (users, user_owners) = bald_pe_incr_weak_users::update(
            &self.session,
            self.roots.users,
            self.roots.user_owners,
            self.roots.groups,
            objects,
            self.roots.count,
        )
        .ok_or("materialized weak user update failed")?;
        let mut memberships = BTreeMap::<u128, Vec<(u128, bool)>>::new();
        for (&key, update) in &self.groups {
            if update.info.strong {
                continue;
            }
            let old = update.previous.public.then_some(update.previous.fallback);
            let new = update.current.public.then_some(update.current.fallback);
            if old != new {
                if let Some(old) = old {
                    memberships.entry(old).or_default().push((key, false));
                }
                if let Some(new) = new {
                    memberships.entry(new).or_default().push((key, true));
                }
            }
        }
        let mut changed = Vec::new();
        for key in needed {
            let (candidate, strong) = if let Some(update) = self.groups.get(&key) {
                (update.current, update.info.strong)
            } else {
                let info = GroupInfo::decode(
                    &groups
                        .get(key)
                        .flatten()
                        .ok_or("active weak group is absent")?,
                )
                .ok_or("active weak group is invalid")?;
                let group = Group::open(&self.session, info.root)
                    .ok_or("active weak candidate frontier is absent")?;
                let candidate = group
                    .selected(|key| match strength.get(key)??.as_ref() {
                        [0] => Some(false),
                        [1] => Some(true),
                        _ => None,
                    })
                    .flatten()
                    .ok_or("active weak election is unproved")?
                    .1;
                (candidate, info.strong)
            };
            if strong {
                continue;
            }
            let value = if candidate.public {
                state
                    .resolve_key(candidate.fallback)
                    .ok_or("a public weak fallback lost its provider")?
            } else {
                match candidate.source {
                    Source::Absolute(value) => Resolved::Absolute(u64::from(value)),
                    Source::Section { section, offset } => bald_pe_incr_weak_placement::resolve(
                        &placements,
                        state,
                        objects,
                        candidate.owner,
                        section,
                        offset,
                    )
                    .ok_or("weak selected private section is unproved")?,
                    Source::Undefined => return Err("weak fallback placement is unproved".into()),
                }
            };
            if state.resolve_key(key) != Some(value) {
                changed.push(key);
            }
            state.add_weak(key, value);
        }
        for (key, changes) in memberships {
            let bytes = active
                .get(key)
                .flatten()
                .ok_or("public fallback dependency coverage is absent")?;
            let root = bytes
                .as_ref()
                .try_into()
                .map_err(|_| "public fallback dependency root is invalid")?;
            let mut frontier = Frontier::new(&self.session, root)
                .ok_or("public fallback dependencies are absent")?;
            for (alias, add) in changes {
                if !add && frontier.get(alias).flatten().as_deref() != Some(&[1]) {
                    return Err("prior weak dependency membership is unproved".into());
                }
                frontier
                    .set(alias, add.then_some(&[1][..]))
                    .ok_or("weak dependency update failed")?;
            }
            active
                .set(key, Some(&frontier.root()))
                .ok_or("weak dependency publication failed")?;
        }
        for (key, bytes, _) in self.owners.drain(..) {
            owners
                .set(key, Some(&bytes))
                .ok_or("weak owner publication failed")?;
        }
        for (key, update) in self.groups {
            groups
                .set(key, Some(&update.info.encode()))
                .ok_or("weak election publication failed")?;
        }
        let mut root =
            Tree::new(&self.session, self.root).ok_or("weak root directory is absent")?;
        for (key, id) in [
            (0, groups.root()),
            (1, owners.root()),
            (2, active.root()),
            (6, users),
            (7, user_owners),
            (8, placements.root()),
        ] {
            root.set(key, Some(&id))
                .ok_or("weak root publication failed")?;
        }
        let mut count = Vec::new();
        bald_cache_codec::write_usize(&mut count, state.objects.len());
        root.set(4, Some(&count))
            .ok_or("weak owner membership publication failed")?;
        state.binding_root = root.root();
        Ok(changed)
    }
}

/// Merge owner-local public declaration deltas; query only names that changed,
/// and only the alias/fallback namespaces the weak forest actually owns.
fn public_delta(
    groups: &Tree<'_>,
    strength: &Tree<'_>,
    old: &[(u128, Id)],
    new: &[(u128, Id)],
) -> Option<bool> {
    let (mut a, mut b) = (0, 0);
    while a < old.len() || b < new.len() {
        let key = old
            .get(a)
            .map_or(u128::MAX, |r| r.0)
            .min(new.get(b).map_or(u128::MAX, |r| r.0));
        let prior = old.get(a).filter(|r| r.0 == key).map(|r| r.1);
        let current = new.get(b).filter(|r| r.0 == key).map(|r| r.1);
        if prior != current && (groups.get(key)?.is_some() || strength.get(key)?.is_some()) {
            return Some(false);
        }
        a += usize::from(prior.is_some());
        b += usize::from(current.is_some());
    }
    Some(true)
}
