//! The global names the sections a patch lays out refer to, told by
//! whether a link that collects unused sections would keep the section.
//!
//! A patch keeps every definition the image has that the changed objects
//! still make, without knowing what uses it. A full link keeps one only for
//! a use: where nothing else names it and nothing the link keeps reaches
//! it, a full link drops it, with the imports, the bindings of a shared
//! library's own exports and the thread-local data that only it uses.
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Plan};
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHT_NOTE, STB_LOCAL};
use rustc_hash::{FxHashMap, FxHashSet};

const SHF_GNU_RETAIN: u64 = 0x20_0000;

#[derive(Default)]
pub struct Names<'o> {
    /// Those a section a full link keeps too refers to.
    pub used: FxHashSet<&'o [u8]>,
    /// Those only the other sections refer to.
    pub unsure: FxHashSet<&'o [u8]>,
    /// One of the other sections is thread-local data.
    pub thread_local: bool,
    /// Each object's, of its sections a full link keeps too: what
    /// another patch may take for a use.
    pub of: Vec<FxHashSet<&'o [u8]>>,
}

/// `unnamed` holds the global names the changed objects define that no
/// other input names and the link itself does not refer to or export.
pub fn names<'o>(objects: &[(&'o Object<'_>, &Old)], plan: &Plan, unnamed: &FxHashSet<Vec<u8>>) -> Names<'o> {
    let laid = |k: usize, section: usize| {
        plan.objects[k].live.get(section) == Some(&true) && objects[k].0.elf.sections[section].flags & SHF_ALLOC != 0
    };
    // A section whose global definitions all lose to another object's is
    // one nothing binds to: what names them means the others.
    let wins = |k: usize, name: &[u8]| plan.defined.get(k).is_some_and(|defined| defined.contains_key(name));
    let lost: Vec<Vec<bool>> = (objects.iter().enumerate())
        .map(|(k, (object, _))| {
            let (mut won, mut lost) = (vec![false; object.elf.sections.len()], vec![false; object.elf.sections.len()]);
            for (i, symbol) in
                object.symbols.iter().enumerate().filter(|(_, s)| s.binding() != STB_LOCAL && s.in_section())
            {
                let of = if wins(k, object.symbol_name(i)) { &mut won } else { &mut lost };
                of[symbol.shndx as usize] = true;
            }
            lost.iter().zip(won).map(|(&lost, won)| lost && !won).collect()
        })
        .collect();
    let laid_for_use = |k: usize, section: usize| laid(k, section) && !lost[k][section];
    // What a full link keeps whatever refers to it, and each definition.
    let mut definers: FxHashMap<&[u8], (usize, usize)> = FxHashMap::default();
    let mut roots: Vec<Vec<usize>> = Vec::with_capacity(objects.len());
    for (k, &(object, old)) in objects.iter().enumerate() {
        let kept = |&i: &usize| {
            let (section, name) = (object.elf.sections[i], object.section_name(i));
            let identifier = name.first().is_some_and(|first| first.is_ascii_alphabetic() || *first == b'_')
                && name.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
            section.flags & SHF_GNU_RETAIN != 0 || object.ordered(i) || identifier || section.kind == SHT_NOTE
        };
        let mut own: Vec<usize> = (0..object.elf.sections.len()).filter(kept).collect();
        for (i, symbol) in object.symbols.iter().enumerate().filter(|(_, s)| s.binding() != STB_LOCAL && s.in_section())
        {
            // A definition another object's wins over is none.
            let name = object.symbol_name(i);
            if !wins(k, name) {
                continue;
            }
            definers.entry(name).or_insert((k, symbol.shndx as usize));
            // A section the patch adds to an unchanged object is there for
            // what refers to it.
            if old.present.is_none() && !unnamed.contains(name) {
                own.push(symbol.shndx as usize);
            }
        }
        own.retain(|&section| laid_for_use(k, section));
        roots.push(own);
    }
    let certain = loop {
        let marked: Vec<Vec<bool>> = (objects.iter().enumerate())
            .map(|(k, (object, _))| object.live(roots[k].iter().copied(), &|section| !laid_for_use(k, section)))
            .collect();
        let mut grew = false;
        for (k, (object, _)) in objects.iter().enumerate() {
            for section in (0..marked[k].len()).filter(|&section| marked[k][section]) {
                for rela in object.relocations_of(section) {
                    let to = definers.get(object.symbol_name(rela.sym as usize)).copied();
                    let global = object.symbols.get(rela.sym as usize).is_some_and(|s| s.binding() != STB_LOCAL);
                    if let Some((j, at)) =
                        to.filter(|&(j, at)| global && j != k && laid_for_use(j, at) && !marked[j][at])
                        && !roots[j].contains(&at)
                    {
                        roots[j].push(at);
                        grew = true;
                    }
                }
            }
            // The exception tables of functions all kept are kept.
            let eh = plan.objects[k].eh.as_ref().filter(|eh| eh.functions.iter().all(|&f| marked[k][f]));
            for &table in eh.iter().flat_map(|eh| &eh.lsdas).filter(|&&table| laid(k, table) && !marked[k][table]) {
                if !roots[k].contains(&table) {
                    roots[k].push(table);
                    grew = true;
                }
            }
        }
        if !grew {
            break marked;
        }
    };
    let mut found = Names::default();
    let mut unsure = FxHashSet::default();
    for (k, &(object, old)) in objects.iter().enumerate() {
        let mut all = FxHashSet::default();
        let mut name = |sym: u32, sure: bool| {
            if object.symbols.get(sym as usize).is_some_and(|symbol| symbol.binding() != STB_LOCAL) {
                let name = object.symbol_name(sym as usize);
                if sure {
                    all.insert(name) && found.used.insert(name)
                } else {
                    unsure.insert(name)
                };
            }
        };
        for section in (0..object.elf.sections.len()).filter(|&section| laid(k, section)) {
            let sure = certain[k][section];
            found.thread_local |= !sure && old.present.is_none() && object.elf.sections[section].flags & SHF_TLS != 0;
            object.relocations_of(section).iter().for_each(|rela| name(rela.sym, sure));
        }
        if let Some(eh) = &plan.objects[k].eh {
            let sure = eh.functions.iter().all(|&function| certain[k][function]);
            eh.relocations.iter().for_each(|rela| name(rela.sym, sure));
        }
        found.of.push(all);
    }
    found.unsure = unsure.into_iter().filter(|name| !found.used.contains(name)).collect();
    found
}
