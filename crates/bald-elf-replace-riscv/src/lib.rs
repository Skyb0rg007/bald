//! What a patch does not write of a RISC-V link, and where a link's
//! relaxation leaves an image that a patch, which relaxes nothing, cannot
//! match.

use bald_elf_replace_elf::{Elf, u32_at};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Plan};
use bald_elf_types::{EM_RISCV, R_RISCV_RELAX, STB_LOCAL, STT_FUNC, STT_SECTION};

/// `STO_RISCV_VARIANT_CC`: a calling convention the loader must be told of.
const VARIANT_CC: u8 = 0x80;

/// The flags of a file's header: whether it has compressed code, its
/// floating-point calling convention.
fn flags(elf: &Elf<'_>) -> Option<u32> {
    u32_at(elf.data, 48)
}

fn identifier(name: &[u8]) -> bool {
    !name.is_empty()
        && (name[0].is_ascii_alphabetic() || name[0] == b'_')
        && name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// Fail where the image, or what `objects` have, is not a patch's to
/// write. `relax` says the image's link relaxes, and `added` names the
/// definitions the patch would newly export.
pub fn check(
    image: &Image<'_>,
    objects: &[(&Object<'_>, &Old)],
    relax: bool,
    added: Option<&rustc_hash::FxHashSet<Vec<u8>>>,
) -> Result<(), String> {
    if image.ibt {
        return Err("an image with landing pads or a shadow stack is not re-placed".into());
    }
    let mut sized = rustc_hash::FxHashSet::default();
    for &(object, old) in objects.iter().filter(|(object, _)| object.elf.header.machine == EM_RISCV) {
        // A link merges them from every object: an image's are what an
        // object that has exactly them leaves, whatever it had before.
        if flags(&object.elf) != flags(&image.elf) {
            return Err("a changed object's RISC-V flags are not the image's, which a full link merges".into());
        }
        if object.symbols.iter().any(|symbol| symbol.other & VARIANT_CC != 0) {
            return Err("a symbol of a variant calling convention needs a full link".into());
        }
        // Where the image has an unchanged object's section, it has it
        // as its link relaxed it: shorter than the object's, and its
        // symbols elsewhere in it.
        if old.present.is_some() && !old.shrunk.is_empty() {
            return Err("an unchanged object with relaxed code would be laid out in part".into());
        }
        let held = |at: u64| old.held.iter().any(|&(start, size)| start <= at && at - start < size.max(1));
        let stays = |(&section, &at): (&usize, &u64)| {
            old.shrunk.contains(&section)
                && (object.ordered(section) || identifier(object.section_name(section)) || held(at))
        };
        if old.was.as_ref().is_some_and(|was| was.iter().any(stays)) {
            return Err("an unchanged object's relaxed code would be written where it is".into());
        }
        // An exported function's size is its code's, which a link's
        // relaxation shortens by what only its own layout decides.
        if relax && image.dynsym.is_some() {
            for section in 0..object.elf.sections.len() {
                let mut relaxable: Vec<u64> = (object.relocations_of(section).iter())
                    .filter(|rela| rela.kind == R_RISCV_RELAX)
                    .map(|rela| rela.offset)
                    .collect();
                if relaxable.is_empty() {
                    continue;
                }
                relaxable.sort_unstable();
                for (index, symbol) in object.symbols.iter().enumerate() {
                    let within = || {
                        let from = relaxable.partition_point(|&at| at < symbol.value);
                        relaxable.get(from).is_some_and(|&at| at - symbol.value < symbol.size)
                    };
                    if symbol.shndx as usize == section
                        && symbol.binding() != STB_LOCAL
                        && symbol.kind() == STT_FUNC
                        && matches!(symbol.visibility(), 0 | 3)
                        && within()
                    {
                        sized.insert(object.symbol_name(index));
                    }
                }
            }
        }
    }
    let added = |name: &[u8]| added.is_some_and(|exports| exports.contains(name));
    let exported = image.exports(&sized);
    if let Some(name) = sized.iter().find(|name| exported.contains(**name) || added(name)) {
        return Err(format!(
            "the image exports {}, whose size a link's relaxation decides",
            String::from_utf8_lossy(name)
        ));
    }
    Ok(())
}

/// GNU's RISC-V links export, from a dynamic image, every definition that
/// live code loads through the GOT: what the image exports follows what
/// its objects load. Fail where the changed objects, laid out by `plan`,
/// load a definition the image does not export, and where the image
/// exports one that none of them loads now unless `stands` says the
/// export stands without them.
pub fn exports(
    image: &Image<'_>,
    objects: &[(&Object<'_>, &Old)],
    plan: &Plan,
    stands: &dyn Fn(&[u8]) -> Result<bool, String>,
) -> Result<(), String> {
    let machine = bald_elf_replace_arch::Machine::Riscv64;
    // Each name loaded, and whether a changed object's view of it hides it.
    let mut loaded: rustc_hash::FxHashMap<&[u8], bool> = rustc_hash::FxHashMap::default();
    for ((object, _), laid) in objects.iter().zip(&plan.objects) {
        for section in (0..object.elf.sections.len()).filter(|&section| laid.live[section]) {
            for rela in object.relocations_of(section).iter().filter(|rela| machine.exports_loaded(rela.kind)) {
                let index = rela.sym as usize;
                let (Some(symbol), Some(target)) = (object.symbols.get(index), laid.targets.get(index)) else {
                    continue;
                };
                // An import's slot is the loader's, and a local's the image's own.
                if symbol.binding() != STB_LOCAL && target.is_some_and(|t| t.import.is_none() && !t.weak_undefined) {
                    *loaded.entry(object.symbol_name(index)).or_default() |= matches!(symbol.visibility(), 1 | 2);
                }
            }
        }
    }
    let names: rustc_hash::FxHashSet<&[u8]> = loaded.keys().copied().collect();
    let exported = image.exports(&names);
    let known = image.globals(&names);
    for (name, hidden) in &loaded {
        let hides =
            |symbol: &Option<bald_elf_replace_elf::Symbol>| symbol.is_some_and(|s| matches!(s.visibility(), 1 | 2));
        if !exported.contains(*name) && !hidden && !known.get(*name).is_some_and(hides) {
            return Err(format!("a load of {} through the GOT would export it", String::from_utf8_lossy(name)));
        }
    }
    let Some(table) = image.dynsym else {
        return Ok(());
    };
    // A copy of a shared library's variable is there for the direct reads.
    let copies = image.copied_names()?;
    for symbol in image.elf.symbols(table).unwrap_or_default().into_iter().skip(1) {
        let name = image.elf.symbol_name(table, symbol).unwrap_or_default();
        let depends = symbol.in_section()
            && symbol.kind() != STT_SECTION
            && !loaded.contains_key(name)
            && !copies.contains(&name);
        if depends && !stands(name)? {
            return Err(format!(
                "the image's export of {} may have been for a load through the GOT that went",
                String::from_utf8_lossy(name)
            ));
        }
    }
    Ok(())
}
