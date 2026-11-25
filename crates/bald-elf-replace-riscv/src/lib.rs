//! What a patch does not write of a RISC-V link, and where a link's
//! relaxation leaves an image that a patch, which relaxes nothing, cannot
//! match.

use bald_elf_replace_elf::{Elf, u32_at};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Plan};
use bald_elf_types::{EM_RISCV, STB_LOCAL, STT_SECTION};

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
/// write. An exported function's size is not among them: it is its
/// code's, which a link's relaxation shortens and a patch does not, as
/// its address is where the code is.
pub fn check(image: &Image<'_>, objects: &[(&Object<'_>, &Old)]) -> Result<(), String> {
    if image.ibt {
        return Err("an image with landing pads or a shadow stack is not re-placed".into());
    }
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
    }
    Ok(())
}

/// What a GNU RISC-V link's loads through the GOT change of the image's
/// exports: definitions to export, by the image's `.symtab` entries where
/// it has them, and exports that go.
#[derive(Default)]
pub struct Loads {
    pub exported: Vec<(Vec<u8>, Option<bald_elf_replace_elf::Symbol>)>,
    pub unexported: Vec<Vec<u8>>,
}

type Defined = [(Vec<u8>, bald_elf_replace_elf::Symbol)];
type Names = rustc_hash::FxHashSet<Vec<u8>>;

impl Loads {
    /// The patch's global definitions `defined` and the new exports
    /// `added`, with these exports taken in: each as the patch writes its
    /// definition, else as the image has it.
    pub fn widen<'a>(
        &self,
        defined: &'a Defined,
        added: Option<&'a Names>,
    ) -> Result<(std::borrow::Cow<'a, Defined>, Option<std::borrow::Cow<'a, Names>>), String> {
        use std::borrow::Cow;
        if self.exported.is_empty() && self.unexported.is_empty() {
            return Ok((Cow::Borrowed(defined), added.map(Cow::Borrowed)));
        }
        let added = added.ok_or("the image's exports are not a patch's to change")?;
        let (mut all, mut more) = (defined.to_vec(), added.clone());
        for (name, symbol) in &self.exported {
            if !defined.iter().any(|(defines, _)| defines == name) {
                let symbol =
                    symbol.ok_or_else(|| format!("{} is loaded but not defined", String::from_utf8_lossy(name)))?;
                all.push((name.clone(), symbol));
            }
            more.insert(name.clone());
        }
        Ok((Cow::Owned(all), Some(Cow::Owned(more))))
    }
}

/// GNU's RISC-V links export, from a dynamic image, every definition that
/// live code loads through the GOT: what the image exports follows what
/// its objects load, and the slots stay the image's own. Tell where the
/// changed objects, laid out by `plan`, load a definition the image has
/// and does not export, and where the image exports one that none of
/// them loads now and `stands` says no other input needs.
pub fn exports(
    image: &Image<'_>,
    objects: &[(&Object<'_>, &Old)],
    plan: &Plan,
    stands: &dyn Fn(&[u8]) -> Result<bool, String>,
) -> Result<Loads, String> {
    let machine = bald_elf_replace_arch::Machine::Riscv64;
    // Each name loaded, and whether a changed object's view of it hides it.
    let mut loaded: rustc_hash::FxHashMap<&[u8], bool> = rustc_hash::FxHashMap::default();
    // An object the patch only adds sections to loads from those the image
    // has of it too, of names the patch may not resolve: each counts if
    // the image defines it.
    let mut held: rustc_hash::FxHashMap<&[u8], bool> = rustc_hash::FxHashMap::default();
    for ((object, old), laid) in objects.iter().zip(&plan.objects) {
        let had = |section: &usize| old.present.as_ref().is_some_and(|present| present.contains_key(section));
        for section in (0..object.elf.sections.len()).filter(|section| laid.live[*section] || had(section)) {
            for rela in object.relocations_of(section).iter().filter(|rela| machine.exports_loaded(rela.kind)) {
                let index = rela.sym as usize;
                let Some(symbol) = object.symbols.get(index).filter(|symbol| symbol.binding() != STB_LOCAL) else {
                    continue;
                };
                let hidden = matches!(symbol.visibility(), 1 | 2);
                // An import's slot is the loader's, and a local's the image's own.
                match laid.targets.get(index).copied().flatten() {
                    Some(t) if t.import.is_none() && !t.weak_undefined => {
                        *loaded.entry(object.symbol_name(index)).or_default() |= hidden
                    }
                    None if !laid.live[section] => *held.entry(object.symbol_name(index)).or_default() |= hidden,
                    _ => {}
                }
            }
        }
    }
    let names: rustc_hash::FxHashSet<&[u8]> = loaded.keys().chain(held.keys()).copied().collect();
    let exported = image.exports(&names);
    let known = image.globals(&names);
    let defines = |name: &&[u8]| known.get(*name).copied().flatten().is_some_and(|symbol| symbol.in_section());
    for (name, hidden) in held.into_iter().filter(|(name, _)| defines(name)) {
        *loaded.entry(name).or_default() |= hidden;
    }
    let mut loads = Loads::default();
    for (name, hidden) in &loaded {
        let hides =
            |symbol: &Option<bald_elf_replace_elf::Symbol>| symbol.is_some_and(|s| matches!(s.visibility(), 1 | 2));
        if exported.contains(*name) || *hidden || known.get(*name).is_some_and(hides) {
            continue;
        }
        let defined = known.get(*name).copied().flatten().filter(|symbol| symbol.in_section());
        loads.exported.push((name.to_vec(), defined));
    }
    let Some(table) = image.dynsym else {
        return Ok(loads);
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
            loads.unexported.push(name.to_vec());
        }
    }
    Ok(loads)
}
