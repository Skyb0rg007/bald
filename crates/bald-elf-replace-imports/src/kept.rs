//! The imports of a link that collects unused sections: it imports a name
//! only for a section it keeps, whatever the sections it drops name.
use crate::{versioned, with_spellings};
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::Shelf;
use bald_elf_types::{SHN_UNDEF, STB_LOCAL};
use rustc_hash::FxHashSet;

/// The global names `object` leaves undefined.
fn undefined<'a>(object: &'a bald_elf_replace_object::Object<'_>) -> impl Iterator<Item = &'a [u8]> {
    let global = |s: &bald_elf_replace_elf::Symbol| s.binding() != STB_LOCAL && s.shndx == u32::from(SHN_UNDEF);
    (0..object.symbols.len()).filter(move |&i| global(&object.symbols[i])).map(|i| object.symbol_name(i))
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

/// What a patch's imports are not, once it knows the sections it keeps.
pub struct Settled {
    /// The imports it would add that no section it keeps uses.
    pub dead: Vec<Vec<u8>>,
    /// The imports earlier patches added that no kept section uses now.
    pub lost: Vec<Vec<u8>>,
}

/// The imports a patch would add, those earlier patches added, and those
/// it takes out already.
pub type Imports<'a> = (&'a [Vec<u8>], &'a [Vec<u8>], &'a [Vec<u8>]);

/// Compare the imports a patch decided on by the names its objects hold
/// with `kept`, the global names the sections it lays out refer to: of
/// those it would add (`added`), and of the image's that a changed object
/// names or named, without those the patch takes out already (`gone`).
/// One of the image's that no section a full link keeps of the changed
/// objects uses stays for an unchanged object's kept section, goes if an
/// earlier patch added it (`removable`), and takes a full link otherwise:
/// as does any that goes while a section only the patch keeps uses it.
pub fn settle(
    image: &Image<'_>,
    changed: &[Changed<'_>],
    shelf: &Shelf<'_, '_, '_>,
    kept: &bald_elf_replace_resolve::kept::Names<'_>,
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
    let now: FxHashSet<&[u8]> = whole.iter().flat_map(|c| undefined(&c.object)).collect();
    let named = |name: &[u8]| now.contains(name) || whole.iter().any(|c| shelf.previously_named(&c.key, name));
    // A shared library binds its own exports as it does imports; a binding
    // in a changed object's own slots goes with them.
    let own = |at: u64| {
        let within = |&(start, size, _): &(u64, u64, bool)| start <= at && at - start < size.max(1);
        changed.iter().any(|c| c.old.replaced().iter().any(within))
    };
    let unsure: FxHashSet<Vec<u8>> = (image.import_names().into_iter().chain(image.bound_exports(&own)))
        .filter(|name| !gone.iter().any(|gone| gone == name))
        .filter(|name| !either(&|name| used.contains(name), name) && either(&named, name))
        .map(<[u8]>::to_vec)
        .collect();
    if unsure.is_empty() {
        return Ok(Settled { dead, lost: Vec::new() });
    }
    let skip = whole.iter().map(|c| c.object.identity).collect();
    let keys = whole.iter().map(|c| c.key.as_str()).collect();
    let live = (shelf.live_users(&with_spellings(&unsure, &versioned), (&skip, &keys)))
        .ok_or("the sections that still use an import are not told")?;
    let lost: Vec<Vec<u8>> = unsure.into_iter().filter(|name| !either(&|name| live.contains(name), name)).collect();
    lost.iter().try_for_each(stays)?;
    if let Some(name) = lost.iter().find(|name| !removable.contains(name)) {
        let name = String::from_utf8_lossy(name);
        return Err(format!("{name} loses its last use in a section the link keeps"));
    }
    Ok(Settled { dead, lost })
}
