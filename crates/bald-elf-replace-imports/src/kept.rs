//! The imports of a link that collects unused sections: it imports a name
//! only for a section it keeps, whatever the sections it drops name.
use crate::{versioned, with_spellings};
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::Shelf;
use bald_elf_types::{SHN_UNDEF, STB_GLOBAL, STB_LOCAL};
use bald_input_name::{name_bytes_hash, name_confirm};
use rayon::prelude::*;
use rustc_hash::FxHashSet;

/// The global names `object` leaves undefined.
fn undefined<'a>(object: &'a bald_elf_replace_object::Object<'_>) -> impl Iterator<Item = &'a [u8]> {
    let global = |s: &bald_elf_replace_elf::Symbol| s.binding() != STB_LOCAL && s.shndx == u32::from(SHN_UNDEF);
    (0..object.symbols.len()).filter(move |&i| global(&object.symbols[i])).map(|i| object.symbol_name(i))
}

/// The global names `object`'s unwind records refer to.
fn unwinding<'a>(object: &'a bald_elf_replace_object::Object<'_>) -> impl Iterator<Item = &'a [u8]> {
    let records = (0..object.elf.sections.len()).filter(|&i| object.section_name(i) == b".eh_frame");
    let global = |i: usize| object.symbols.get(i).is_some_and(|symbol| symbol.binding() != STB_LOCAL);
    let names = records.flat_map(|i| object.relocations_of(i)).map(|rela| rela.sym as usize);
    names.filter(move |&i| global(i)).map(|i| object.symbol_name(i))
}

/// The global names the changed objects define that no other input names
/// and the link neither exports (`exported`, of the new ones) nor refers
/// to itself (`required`): what defines one is kept for what reaches it.
pub fn unnamed(
    image: &Image<'_>,
    changed: &[Changed<'_>],
    shelf: &Shelf<'_, '_, '_>,
    (exported, required): (&FxHashSet<Vec<u8>>, &FxHashSet<Vec<u8>>),
) -> FxHashSet<Vec<u8>> {
    let whole = || changed.iter().filter(|c| c.old.present.is_none());
    let defined = |c: &Changed<'_>| {
        let global = |(_, s): &(usize, &bald_elf_replace_elf::Symbol)| s.binding() != STB_LOCAL && s.in_section();
        let names = c.object.symbols.iter().enumerate().filter(global).map(|(i, _)| c.object.symbol_name(i).to_vec());
        names.collect::<Vec<_>>()
    };
    let mut names: FxHashSet<Vec<u8>> =
        whole().flat_map(defined).filter(|name| !exported.contains(name) && !required.contains(name)).collect();
    let named = shelf.named(&names, &whole().map(|c| c.key.clone()).collect());
    let exports = image.exports(&names.iter().map(Vec::as_slice).collect());
    names.retain(|name| !named.contains(name) && !exports.contains(name.as_slice()));
    names
}

/// A name as the cache keeps it: its length and two hashes.
type Key = (u32, u64, u64);

/// The names the sections the image keeps of `c` referred to before the
/// edit: what an earlier patch recorded of the sections it laid out, and
/// for an object as the full link had it, the relocation records the cache
/// keeps of each section the link placed. `None` where neither says.
fn before(shelf: &Shelf<'_, '_, '_>, c: &Changed<'_>, key: &dyn Fn(&[u8]) -> Key) -> Option<FxHashSet<Key>> {
    let record = shelf.state.and_then(|state| state.objects.iter().find(|object| object.key == c.key));
    let mut keys: FxHashSet<Key> = record.iter().flat_map(|record| &record.used).map(|name| key(name)).collect();
    if record.is_some_and(|record| record.present.is_none()) {
        return Some(keys);
    }
    let entry = bald_elf_replace_old::recorded(shelf.loaded, &c.key)?;
    let blob = bald_input_cache_fingerprint::decode_patch_blob(entry.patch).filter(|blob| blob.incremental)?;
    for &section in blob.jobs.keys() {
        for record in blob.relocation_snapshot(section)?.bytes.as_chunks::<24>().0 {
            let symbol = u32::from_le_bytes([record[12], record[13], record[14], record[15]]) as usize;
            let meta = symbol.checked_sub(entry.first_global as usize).and_then(|global| entry.meta.get(global));
            keys.extend(meta.map(|meta| (meta.len, meta.h, meta.c)));
        }
    }
    Some(keys)
}

/// The names of `keys`: those the changed objects still hold or the image
/// binds (`bound`), and the image's own definitions for the rest.
fn named(
    image: &Image<'_>,
    (changed, bound): (&[Changed<'_>], &FxHashSet<&[u8]>),
    keys: &FxHashSet<Key>,
    key: &(dyn Fn(&[u8]) -> Key + Sync),
) -> Vec<Vec<u8>> {
    let held = changed.iter().flat_map(|c| (0..c.object.symbols.len()).map(|i| c.object.symbol_name(i)));
    let mut names: FxHashSet<&[u8]> =
        held.chain(bound.iter().copied()).filter(|name| keys.contains(&key(name))).collect();
    // A large image has a million names to hash: only for a name the
    // changed objects hold no longer.
    if let (Some(table), Some(symbols)) = (image.symtab.filter(|_| names.len() < keys.len()), image.symbols()) {
        let defined = symbols.par_iter().filter(|symbol| symbol.shndx != u32::from(SHN_UNDEF));
        let of_image = defined.filter_map(|symbol| image.elf.symbol_name(table, *symbol));
        names.extend(of_image.filter(|name| keys.contains(&key(name))).collect::<Vec<_>>());
    }
    names.into_iter().map(<[u8]>::to_vec).collect()
}

/// What a patch's imports are not, once it knows the sections it keeps.
pub struct Settled {
    /// The imports it would add that no section it keeps uses.
    pub dead: Vec<Vec<u8>>,
    /// The imports earlier patches added that no kept section uses now.
    pub lost: Vec<Vec<u8>>,
    /// Each changed object's key with the names its sections a full link
    /// keeps use, and the `.symtab` entry the full link's records tell it by.
    pub used: Vec<(String, Vec<Vec<u8>>, u32)>,
}

/// The imports a patch would add, those earlier patches added, and those
/// it takes out already.
pub type Imports<'a> = (&'a [Vec<u8>], &'a [Vec<u8>], &'a [Vec<u8>]);

/// Compare what a patch decided by the names its objects hold with `kept`,
/// the global names the sections it lays out refer to.
///
/// An import it would add (`added`) that no section a full link keeps
/// uses is left out. A name such a section of a changed object used before
/// the edit and none uses now has lost a use: an import of the image's
/// (without those the patch takes out already, `gone`) then stays for an
/// unchanged object's kept section, goes if an earlier patch added it
/// (`removable`), and takes a full link otherwise; and what an unchanged
/// object defines takes a full link unless another kept section uses it,
/// for a full link may drop it, with what only it uses. Any import that
/// goes while a section only the patch keeps uses it takes a full link.
pub fn settle(
    image: &Image<'_>,
    changed: &[Changed<'_>],
    shelf: &Shelf<'_, '_, '_>,
    (kept, reach): (&bald_elf_replace_resolve::kept::Names<'_>, Option<&bald_elf_replace_reach::Reach>),
    (added, removable, gone): Imports<'_>,
) -> Result<Settled, String> {
    if kept.thread_local {
        return Err("thread-local data nothing uses any more shapes each thread's block".into());
    }
    let used = &kept.used;
    let stays = |name: &Vec<u8>| match kept.unsure.contains(name.as_slice()) {
        true => Err(format!("only code a full link drops uses {}", String::from_utf8_lossy(name))),
        false => Ok(()),
    };
    let dead: Vec<Vec<u8>> = added.iter().filter(|name| !used.contains(name.as_slice())).cloned().collect();
    dead.iter().try_for_each(stays)?;
    let versioned = versioned(image);
    let either = |holds: &dyn Fn(&[u8]) -> bool, name: &[u8]| {
        holds(name) || versioned.get(name).is_some_and(|spelled| holds(spelled))
    };
    let whole: Vec<&Changed<'_>> = changed.iter().filter(|c| c.old.present.is_none()).collect();
    let key = |name: &[u8]| (name.len() as u32, name_bytes_hash(name), name_confirm(shelf.keys, name));
    // The names that lost a use, where the records say what was used.
    let was: Option<Vec<FxHashSet<Key>>> = whole.iter().map(|c| before(shelf, c, &key)).collect();
    let still: FxHashSet<Key> = used.iter().map(|name| key(name)).collect();
    let went: Option<FxHashSet<Key>> =
        was.map(|was| was.into_iter().flatten().filter(|key| !still.contains(key)).collect());
    let now: FxHashSet<&[u8]> = whole.iter().flat_map(|c| undefined(&c.object)).collect();
    // A name the records do not show used may have been, in the unwind
    // records or by an object of which nothing says: it counts as one that
    // lost a use if a changed object named it and names it no longer, or
    // names it in unwind records.
    let unwound: FxHashSet<&[u8]> = whole.iter().flat_map(|c| unwinding(&c.object)).collect();
    let held = crate::named::named_before(shelf, whole.iter().map(|c| c.key.as_str()));
    let lost_use = |name: &[u8]| match &went {
        Some(went) => went.contains(&key(name)) || unwound.contains(name) || held(name) && !now.contains(name),
        None => now.contains(name) || held(name),
    };
    // A shared library binds its own exports as it does imports; a binding
    // in a changed object's own slots goes with them.
    let own = crate::owned(changed);
    let bound: FxHashSet<&[u8]> = image.import_names().into_iter().chain(image.bound_exports(&own)).collect();
    let unsure: FxHashSet<Vec<u8>> = (bound.iter().copied())
        .filter(|name| !gone.iter().any(|gone| gone == name))
        .filter(|name| !either(&|name| used.contains(name), name) && either(&lost_use, name))
        .map(<[u8]>::to_vec)
        .collect();
    // What an unchanged object defines, the image has, and lost a use.
    let defines = |c: &&Changed<'_>, name: &[u8]| {
        c.old.globals.contains_key(name)
            || (0..c.object.symbols.len()).any(|i| c.object.symbol_name(i) == name && c.object.symbols[i].in_section())
    };
    let mut defined: FxHashSet<Vec<u8>> = match &went {
        Some(went) if !went.is_empty() => named(image, (changed, &bound), went, &key).into_iter().collect(),
        _ => FxHashSet::default(),
    };
    defined.retain(|name| !bound.contains(name.as_slice()) && !changed.iter().any(|c| defines(&c, name)));
    let exported = image.exports(&defined.iter().map(Vec::as_slice).collect());
    let held_by_image = image.globals(&defined.iter().map(Vec::as_slice).collect());
    defined.retain(|name| held_by_image.contains_key(name) && !exported.contains(name));
    // What tells each object in the full link's records.
    let owner = |key: &str| {
        let record = shelf.state.and_then(|state| state.objects.iter().find(|object| object.key == key));
        let recorded = || bald_elf_replace_old::order(shelf.loaded, key).and_then(|order| u32::try_from(order).ok());
        record.map_or_else(recorded, |record| Some(record.owner)).unwrap_or(u32::MAX)
    };
    let laid = |k: usize, c: &Changed<'_>| {
        let record = shelf.state.and_then(|state| state.objects.iter().find(|object| object.key == c.key));
        let kept_before =
            record.filter(|_| c.old.present.is_some()).into_iter().flat_map(|record| record.used.iter().cloned());
        let names: FxHashSet<Vec<u8>> = kept.of[k].iter().map(|name| name.to_vec()).chain(kept_before).collect();
        (c.key.clone(), names.into_iter().collect(), owner(&c.key))
    };
    let used_by = changed.iter().enumerate().map(|(k, c)| laid(k, c)).collect();
    if unsure.is_empty() && defined.is_empty() {
        return Ok(Settled { dead, lost: Vec::new(), used: used_by });
    }
    let skip = whole.iter().map(|c| c.object.identity).collect();
    let keys = whole.iter().map(|c| c.key.as_str()).collect();
    let asked: FxHashSet<Vec<u8>> =
        with_spellings(&unsure, &versioned).into_iter().chain(defined.iter().cloned()).collect();
    // An unchanged object's section counts for a use while the chain of
    // references that kept it holds: through no object that changes now,
    // or that a patch laid out again.
    let again = shelf.state.iter().flat_map(|state| &state.objects).filter(|object| object.present.is_none());
    let moved: FxHashSet<u32> = again.map(|object| object.owner).chain(whole.iter().map(|c| owner(&c.key))).collect();
    let owners = std::cell::RefCell::new(rustc_hash::FxHashMap::<String, u32>::default());
    // An unchanged object is asked of by its key in the cache, which finds
    // its record at once: by a codegen unit's stable name every record is
    // looked through, and a Rust program's edit asks of thousands.
    let orders = std::cell::OnceCell::new();
    let records: rustc_hash::FxHashMap<&str, _> =
        shelf.state.iter().flat_map(|state| &state.objects).map(|object| (object.key.as_str(), object)).collect();
    let recorded = |key: &str| {
        let record = records.get(bald_elf_replace_old::stable(key).as_str());
        let order = || {
            let told = orders.get_or_init(|| bald_elf_replace_old::orders(shelf.loaded)).get(key.as_bytes()).copied();
            told.or_else(|| bald_elf_replace_old::order(shelf.loaded, key)).and_then(|order| u32::try_from(order).ok())
        };
        record.map_or_else(order, |record| Some(record.owner)).unwrap_or(u32::MAX)
    };
    let noted = std::cell::RefCell::new(Vec::new());
    // The link records one chain that kept each section. Where it runs
    // through an object that changes, a section that defines what the
    // patch's kept sections refer to is kept by them: `core::panicking`'s
    // `panic_fmt` by any of thousands, though its chain ran through the
    // codegen unit an edit changed.
    let facts = std::cell::RefCell::new(rustc_hash::FxHashMap::<String, Option<Facts>>::default());
    // Owners back to keys, for a chain that comes to a changed object.
    let keyed = std::cell::OnceCell::new();
    let rescued = |owner: u32, section: usize| {
        let keyed = keyed.get_or_init(|| {
            let orders = orders.get_or_init(|| bald_elf_replace_old::orders(shelf.loaded));
            let mut keyed: rustc_hash::FxHashMap<u32, String> = (orders.iter())
                .filter_map(|(key, &order)| {
                    Some((u32::try_from(order).ok()?, std::str::from_utf8(key).ok()?.to_owned()))
                })
                .collect();
            keyed.extend(records.values().map(|record| (record.owner, record.key.clone())));
            keyed
        });
        let (Some(key), Some(reach)) = (keyed.get(&owner), reach) else { return false };
        let mut facts = facts.borrow_mut();
        let Some(facts) = facts.entry(key.clone()).or_insert_with(|| Facts::of(shelf, key)) else { return false };
        // From the section, through those of the object that refer to it.
        let changed = |other: u32| moved.contains(&other);
        let (mut queue, mut seen) = (vec![section], FxHashSet::default());
        while let Some(at) = queue.pop() {
            if !seen.insert(at) || seen.len() > 256 {
                return false;
            }
            if facts.defines.get(&at).is_some_and(|names| names.iter().any(|name| used.contains(name.as_slice()))) {
                return true;
            }
            for &from in facts.referred.get(&at).into_iter().flatten() {
                if reach.holds(owner, from, &changed) {
                    return true;
                }
                queue.push(from);
            }
        }
        false
    };
    let held = |key: &str, section: usize| {
        let owner = *owners.borrow_mut().entry(key.to_owned()).or_insert_with(|| recorded(key));
        // (A changed object of no owner is a codegen unit the link did not
        // have, on no chain it noted, or one whose sections the record
        // names by no owner: a chain through it holds for no one.)
        let changed = |other: u32| moved.contains(&other);
        reach.is_some_and(|reach| reach.holds_rescued(owner, section, (&changed, &rescued), &mut noted.borrow_mut()))
    };
    let users = (&skip, &keys, &held as &bald_elf_replace_inputs::live::Kept<'_>);
    let live = shelf.live_users(&asked, users).ok_or("the sections that still use a name are not told")?;
    // A full link drops what defines the others, and what only that keeps.
    let unused = defined.into_iter().filter(|name| !live.contains(name)).collect();
    bald_elf_replace_drops::harmless(image, shelf, unused, &bound, users)?;
    let lost: Vec<Vec<u8>> = unsure.into_iter().filter(|name| !either(&|name| live.contains(name), name)).collect();
    lost.iter().try_for_each(stays)?;
    if let Some(name) = lost.iter().find(|name| !removable.contains(name)) {
        let name = String::from_utf8_lossy(name);
        return Err(format!("{name} loses its last use in a section the link keeps"));
    }
    Ok(Settled { dead, lost, used: used_by })
}

/// What a patch asks of an unchanged object whose section's chain on
/// record does not hold: the names each section defines strongly (a weak
/// definition may have lost to another's), and the loaded sections that
/// refer to each.
struct Facts {
    defines: rustc_hash::FxHashMap<usize, Vec<Vec<u8>>>,
    referred: rustc_hash::FxHashMap<usize, Vec<usize>>,
}

impl Facts {
    fn of(shelf: &Shelf<'_, '_, '_>, key: &str) -> Option<Self> {
        let elf = bald_elf_replace_elf::Elf::parse(bald_elf_replace_drops::object(shelf, key)?)?;
        let table = elf.sections.iter().position(|section| section.kind == bald_elf_types::SHT_SYMTAB)?;
        let symbols = elf.symbols(table)?;
        let mut defines: rustc_hash::FxHashMap<usize, Vec<Vec<u8>>> = rustc_hash::FxHashMap::default();
        for symbol in symbols.iter().filter(|symbol| symbol.binding() == STB_GLOBAL && symbol.in_section()) {
            defines.entry(symbol.shndx as usize).or_default().push(elf.symbol_name(table, *symbol)?.to_vec());
        }
        let mut referred: rustc_hash::FxHashMap<usize, Vec<usize>> = rustc_hash::FxHashMap::default();
        let relocations = (0..elf.sections.len()).filter(|&i| {
            let section = elf.sections[i];
            let from = elf.sections.get(section.info as usize);
            matches!(section.kind, bald_elf_types::SHT_RELA | bald_elf_types::SHT_CREL)
                && from.is_some_and(|from| from.flags & bald_elf_types::SHF_ALLOC != 0)
        });
        for i in relocations {
            let from = elf.sections[i].info as usize;
            for rela in elf.relas(i)? {
                let to = symbols.get(rela.sym as usize).filter(|symbol| symbol.in_section()).map(|s| s.shndx as usize);
                if let Some(to) = to.filter(|&to| to != from) {
                    referred.entry(to).or_default().push(from);
                }
            }
        }
        Some(Self { defines, referred })
    }
}
