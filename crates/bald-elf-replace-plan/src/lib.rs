//! Where a re-placing patch puts each changed object's live sections, and
//! what each of their symbols resolves to (`docs/elf-incremental.md`).

mod resolve;

use bald_elf_replace_eh::Selected;
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_reloc::Target;
use bald_elf_types::{
    SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_GROUP, SHT_NOBITS, SHT_NOTE, STB_WEAK,
    STT_FUNC,
};
use rustc_hash::{FxHashMap, FxHashSet};

/// `SHF_GNU_RETAIN`: kept by `--gc-sections` without a reference.
const SHF_GNU_RETAIN: u64 = 0x20_0000;

/// A name a changed object defines in the image now.
#[derive(Clone, Copy, Debug)]
pub struct Pinned {
    /// Its address, which everything that refers to it uses.
    pub address: u64,
    /// The bytes from there to the end of the section that holds it.
    pub room: u64,
    pub function: bool,
}

/// Where a changed object is in the image now.
#[derive(Default)]
pub struct Old {
    /// Its loaded sections: address, size, executable.
    pub ranges: Vec<(u64, u64, bool)>,
    pub globals: FxHashMap<Vec<u8>, Pinned>,
}

/// The unused part of a patch segment.
#[derive(Clone, Copy, Debug)]
pub struct Cursor {
    pub next: u64,
    pub end: u64,
}

impl Cursor {
    pub fn take(&mut self, size: u64, align: u64) -> Result<u64, String> {
        let align = align.max(1);
        let at = self.next.div_ceil(align) * align;
        if at.saturating_add(size) > self.end {
            return Err("a patch segment is full".into());
        }
        self.next = at + size;
        Ok(at)
    }
}

pub struct Areas {
    pub code: Cursor,
    pub rodata: Cursor,
    pub data: Cursor,
}

pub struct Options {
    pub gc: bool,
    pub pie: bool,
    pub relax: bool,
}

/// One changed object's layout.
pub struct Laid {
    pub live: Vec<bool>,
    /// Each live allocated section's address.
    pub address: Vec<Option<u64>>,
    /// Each symbol's resolution, for the symbols live relocations use.
    pub targets: Vec<Option<Target>>,
    /// The object's `.eh_frame` records for its live functions.
    pub eh: Option<Selected>,
    pub eh_section: Option<usize>,
}

/// A GOT slot a patch adds, and what it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Address(u64),
    Import(u32),
}

pub struct Plan {
    pub objects: Vec<Laid>,
    /// `jmp rel32`s at pinned addresses whose functions moved: (at, to).
    pub thunks: Vec<(u64, u64)>,
    /// `jmp *slot(%rip)` stubs for direct calls to imports: (at, slot).
    pub stubs: Vec<(u64, u64)>,
    pub slots: Vec<(u64, Slot)>,
    /// The old loaded ranges no section uses any more.
    pub freed: Vec<(u64, u64, bool)>,
    /// The names each object defines, for the next patch's pinning.
    pub defined: Vec<FxHashMap<Vec<u8>, Pinned>>,
}

/// Lay out `objects` (each with where it is now) in `areas`.
pub fn plan(
    image: &Image<'_>,
    objects: &[(&Object<'_>, &Old)],
    areas: &mut Areas,
    options: &Options,
) -> Result<Plan, String> {
    for (object, _) in objects {
        if (0..object.elf.sections.len()).any(|i| {
            object.section_name(i).starts_with(b".debug_") && object.elf.sections[i].size != 0
        }) {
            return Err("a changed object's debug sections are not re-placed".into());
        }
    }
    let names = names_of(objects);
    // A name several objects define binds to one of them, which the image
    // does not record: a changed object defining or using it links in full.
    let mut image_globals = FxHashMap::default();
    for (name, symbol) in image.globals(&names) {
        let symbol = symbol
            .ok_or_else(|| format!("{} has several definitions", String::from_utf8_lossy(&name)))?;
        image_globals.insert(name, symbol);
    }
    let imports = image.imports(&names);
    let exports = image.exports(&names);
    // An image that exports a changed object's names would export its new
    // ones too, which needs a full link's dynamic symbols.
    for (object, old) in objects {
        if !old.globals.keys().any(|name| exports.contains(name)) {
            continue;
        }
        let new = (object.symbols.iter().enumerate()).find(|(i, symbol)| {
            symbol.binding() != bald_elf_types::STB_LOCAL
                && symbol.in_section()
                && symbol.visibility() == bald_elf_replace_elf::STV_DEFAULT
                && !old.globals.contains_key(object.symbol_name(*i))
        });
        if let Some((i, _)) = new {
            return Err(format!(
                "the image would export {}",
                String::from_utf8_lossy(object.symbol_name(i))
            ));
        }
    }
    let in_old = |address: u64| {
        objects.iter().any(|(_, old)| {
            old.ranges
                .iter()
                .any(|&(start, size, _)| start <= address && address < start + size.max(1))
        })
    };
    // Each kept group's signature, so that a later object's copy is discarded.
    let mut kept_groups: FxHashSet<&[u8]> = FxHashSet::default();
    let mut discarded_sections: Vec<Vec<bool>> = Vec::new();
    for (object, _) in objects {
        let mut discarded = vec![false; object.elf.sections.len()];
        for group in &object.groups {
            if !group.comdat {
                continue;
            }
            let elsewhere = image_globals
                .get(group.signature)
                .is_some_and(|symbol| !in_old(symbol.value));
            if elsewhere || !kept_groups.insert(group.signature) {
                for &member in &group.members {
                    discarded[member] = true;
                }
            }
        }
        discarded_sections.push(discarded);
    }
    let defined_now: FxHashSet<&[u8]> = objects
        .iter()
        .zip(&discarded_sections)
        .flat_map(|((object, _), discarded)| {
            (object.symbols.iter().enumerate())
                .filter(move |(_, symbol)| {
                    symbol.binding() != bald_elf_types::STB_LOCAL
                        && symbol.in_section()
                        && !discarded
                            .get(symbol.shndx as usize)
                            .copied()
                            .unwrap_or(true)
                })
                .map(move |(i, _)| object.symbol_name(i))
        })
        .collect();
    for (_, old) in objects {
        if let Some(name) = old
            .globals
            .keys()
            .find(|name| !defined_now.contains(name.as_slice()))
        {
            return Err(format!(
                "a changed object no longer defines {}",
                String::from_utf8_lossy(name)
            ));
        }
    }
    let mut plan = Plan {
        objects: Vec::new(),
        thunks: Vec::new(),
        stubs: Vec::new(),
        slots: Vec::new(),
        freed: Vec::new(),
        defined: Vec::new(),
    };
    let mut reused: Vec<(u64, u64)> = Vec::new();
    for ((object, old), discarded) in objects.iter().zip(&discarded_sections) {
        let laid = lay_out(
            object,
            old,
            discarded,
            &image_globals,
            &imports,
            &in_old,
            areas,
            options,
            &mut plan,
            &mut reused,
        )?;
        plan.objects.push(laid);
    }
    resolve::resolve(
        image,
        objects,
        &image_globals,
        &imports,
        areas,
        options,
        &mut plan,
    )?;
    // What the new layout no longer uses of the old one.
    for (_, old) in objects {
        for &(start, size, executable) in &old.ranges {
            if !reused
                .iter()
                .any(|&(at, len)| at <= start && start + size <= at + len)
            {
                plan.freed.push((start, size, executable));
            }
        }
    }
    Ok(plan)
}

/// Every global name the objects define or use.
fn names_of<'a>(objects: &[(&Object<'a>, &Old)]) -> FxHashSet<&'a [u8]> {
    let mut names = FxHashSet::default();
    for (object, _) in objects {
        for (i, symbol) in object.symbols.iter().enumerate() {
            if symbol.binding() != bald_elf_types::STB_LOCAL {
                names.insert(object.symbol_name(i));
            }
        }
        for group in &object.groups {
            names.insert(group.signature);
        }
    }
    names
}

/// Sections a patch never lays out: they describe the object, not its image.
fn ignored(object: &Object<'_>, index: usize) -> bool {
    let section = object.elf.sections[index];
    section.flags & SHF_ALLOC == 0
        || section.kind == SHT_GROUP
        || object.section_name(index) == b".eh_frame"
        || (section.kind == SHT_NOTE && object.section_name(index) == b".note.gnu.property")
}

#[allow(clippy::too_many_arguments)]
fn lay_out(
    object: &Object<'_>,
    old: &Old,
    discarded: &[bool],
    image_globals: &FxHashMap<Vec<u8>, bald_elf_replace_elf::Symbol>,
    imports: &FxHashMap<Vec<u8>, bald_elf_replace_image::Import>,
    in_old: &dyn Fn(u64) -> bool,
    areas: &mut Areas,
    options: &Options,
    plan: &mut Plan,
    reused: &mut Vec<(u64, u64)>,
) -> Result<Laid, String> {
    let sections = object.elf.sections.len();
    let eh_section = (0..sections).find(|&i| object.section_name(i) == b".eh_frame");
    // The globals each section defines that something may already use.
    let mut pinned_in: Vec<Vec<(u64, Pinned)>> = vec![Vec::new(); sections];
    let mut defined = FxHashMap::default();
    for (i, symbol) in object.symbols.iter().enumerate() {
        if symbol.binding() == bald_elf_types::STB_LOCAL || !symbol.in_section() {
            continue;
        }
        let section = symbol.shndx as usize;
        if discarded.get(section).copied().unwrap_or(true) {
            continue;
        }
        let name = object.symbol_name(i);
        if let Some(&pinned) = old.globals.get(name) {
            pinned_in[section].push((symbol.value, pinned));
        } else if let Some(other) = image_globals.get(name) {
            if !in_old(other.value) {
                if symbol.binding() != STB_WEAK {
                    return Err(format!(
                        "{} is defined by another object too",
                        String::from_utf8_lossy(name)
                    ));
                }
                // A weak copy that loses: the name stays its definer's.
                continue;
            }
        } else if imports.contains_key(name) {
            return Err(format!(
                "a changed object now defines {}, which the image imports",
                String::from_utf8_lossy(name)
            ));
        }
        defined.insert(
            name.to_vec(),
            (section, symbol.value, symbol.kind() == STT_FUNC),
        );
    }
    let skip = |section: usize| discarded[section] || Some(section) == eh_section;
    let roots: Vec<usize> = (0..sections)
        .filter(|&i| !ignored(object, i) && !discarded[i])
        .filter(|&i| {
            !options.gc
                || !pinned_in[i].is_empty()
                || object.elf.sections[i].flags & SHF_GNU_RETAIN != 0
        })
        .collect();
    let mut live = object.live(roots.iter().copied(), &skip);
    // The exception tables of live functions are live, and what they reach.
    let mut eh = None;
    if let Some(eh_index) = eh_section {
        loop {
            let data = object.elf.bytes(eh_index).ok_or("a bad .eh_frame")?;
            let section_of = |rela: &bald_elf_replace_elf::Rela| {
                let symbol = object.symbols.get(rela.sym as usize)?;
                symbol.in_section().then_some(symbol.shndx as usize)
            };
            let selected = bald_elf_replace_eh::select(
                data,
                &object.relocations_of(eh_index),
                &section_of,
                &|section| live.get(section).copied().unwrap_or(false),
            )?;
            let missing: Vec<usize> = (selected.lsdas.iter().copied())
                .filter(|&lsda| !live[lsda])
                .collect();
            if missing.is_empty() {
                eh = Some(selected);
                break;
            }
            let roots: Vec<usize> = (0..sections).filter(|&i| live[i]).chain(missing).collect();
            live = object.live(roots, &skip);
        }
    }
    let mut address = vec![None; sections];
    for i in 0..sections {
        if !live[i] || ignored(object, i) {
            live[i] &= !ignored(object, i);
            continue;
        }
        let section = object.elf.sections[i];
        if section.flags & SHF_TLS != 0 {
            return Err("a changed object's thread-local data is not re-placed".into());
        }
        if object.ordered(i) {
            return Err(format!(
                "{} is ordered by its place in the image",
                String::from_utf8_lossy(object.section_name(i))
            ));
        }
        let executable = section.flags & SHF_EXECINSTR != 0;
        // Back where it was, if its pinned names keep their addresses.
        if let Some(&(value, pinned)) = pinned_in[i].first() {
            let base = pinned.address.wrapping_sub(value);
            let consistent = pinned_in[i]
                .iter()
                .all(|&(v, p)| p.address == base.wrapping_add(v));
            let fits = consistent
                && pinned_in[i]
                    .iter()
                    .all(|&(v, p)| v <= section.size && section.size - v <= p.room);
            if fits && section.kind != SHT_NOBITS {
                address[i] = Some(base);
                reused.push((base, section.size));
                continue;
            }
        }
        let area = if executable {
            &mut areas.code
        } else if section.flags & SHF_WRITE != 0 {
            &mut areas.data
        } else {
            &mut areas.rodata
        };
        let at = area.take(section.size, section.align)?;
        address[i] = Some(at);
        for &(value, pinned) in &pinned_in[i] {
            if !(pinned.function || executable) || pinned.room < 5 {
                return Err("a changed object's data moved, and something may refer to it".into());
            }
            plan.thunks.push((pinned.address, at + value));
            reused.push((pinned.address, 5));
        }
    }
    let mut names = FxHashMap::default();
    for (name, (section, value, function)) in defined {
        let Some(base) = address.get(section).copied().flatten() else {
            continue;
        };
        // A pinned name keeps its address and the room there; a new one is
        // where its section went.
        let (address, room) = old.globals.get(&name).map_or(
            (
                base + value,
                object.elf.sections[section].size.saturating_sub(value),
            ),
            |p| (p.address, p.room),
        );
        names.insert(
            name,
            Pinned {
                address,
                room,
                function,
            },
        );
    }
    plan.defined.push(names);
    Ok(Laid {
        live,
        address,
        targets: Vec::new(),
        eh,
        eh_section,
    })
}
