//! Re-placed objects' section locations and symbols.
use bald_elf_replace_eh::Selected;
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_reloc::Target;
use bald_elf_replace_spans::Spans;
use bald_elf_types::{SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_NOTE, STB_WEAK, STT_FUNC};
use rustc_hash::{FxHashMap, FxHashSet};
const SHF_GNU_RETAIN: u64 = 0x20_0000;
/// A name a changed object defines in the image now.
#[derive(Clone, Copy, Debug)]
pub struct Pinned {
    /// Its address, which everything that refers to it uses.
    pub address: u64,
    /// The bytes from there to the end of the section that holds it.
    pub room: u64,
    pub function: bool,
    pub size: u64,
    /// Its definition is weak: one of several a link chooses among.
    pub weak: bool,
    /// Its definition's own visibility, where the records keep it.
    pub visibility: Option<u8>,
    /// Its address is other sections' too, as identical code folding left
    /// it: a definition laid out again goes elsewhere, with no jump from here.
    pub shared: bool,
}
/// Where a changed object is in the image now.
#[derive(Default)]
pub struct Old {
    pub gnu_calls: Vec<(u32, u64, u64)>,
    /// The globals whose addresses its placed code took, as the cache has their names.
    pub addressed: Vec<(u32, u64, u64)>,
    /// Its loaded sections: address, size, executable.
    pub ranges: Vec<(u64, u64, bool)>,
    pub globals: FxHashMap<Vec<u8>, Pinned>,
    /// Local image names owned by the previous placement.
    pub locals: Vec<Vec<u8>>,
    /// Its .debug_info/.debug_aranges contributions: (section, offset, size).
    pub debug: Vec<(Vec<u8>, u64, u64)>,
    /// Unchanged objects' existing sections; patches only add sections to them.
    pub present: Option<FxHashMap<usize, u64>>,
    /// Zero-filled TLS ranges in the template, possibly sharing other sections' addresses.
    pub tls: Vec<(u64, u64)>,
    /// Where it has entries in an initializer array that a priority, or a
    /// section name the cache does not show, may have ordered.
    pub prioritized: Vec<u64>,
    /// Its thread-local sections' shape (`bald_input_fingerprint::tls_shape`)
    /// and its accesses through the loader (`bald_elf_replace_tls::uses`), as recorded.
    pub tls_shape: Option<u64>,
    pub tls_uses: Option<u64>,
    /// The accesses themselves, where the cache has them (`bald_elf_replace_tls::used`).
    pub tls_read: Option<Vec<bald_elf_replace_tls::Used>>,
    /// Its loaded note sections' hash, likewise.
    pub notes: Option<u64>,
    /// For an object laid out again though nothing in it changed: where
    /// each of its sections is, by index. One whose place in the image is
    /// its meaning is written there again.
    pub was: Option<FxHashMap<usize, u64>>,
    /// The loaded ranges of its sections that other sections were folded
    /// into: they are not among `ranges`, and stay as they are.
    pub held: Vec<(u64, u64)>,
    /// For an unchanged object: its sections that were folded into
    /// another's, each with that one's address. They stay folded.
    pub folded: FxHashMap<usize, u64>,
    /// For an unchanged object: its sections the link's relaxation made
    /// shorter than a patch lays them out.
    pub shrunk: Vec<usize>,
}
impl Old {
    /// The loaded ranges a patch rewrites: an unchanged object's stay.
    pub fn replaced(&self) -> &[(u64, u64, bool)] {
        if self.present.is_some() { &[] } else { &self.ranges }
    }
}
/// Where a changed object's initializer sections of `kind` go (`bald_elf_replace_own::array_slots`).
type Kept<'a> = (&'a dyn Fn(usize) -> bool, bool);
fn slots(image: &Image<'_>, object: &Object<'_>, old: &Old, kind: u32, kept: Kept<'_>) -> Vec<(u64, usize)> {
    bald_elf_replace_own::array_slots(&image.elf, object, (old.replaced(), &old.prioritized), kind, kept)
}
/// The ranges a patch rewrites of `objects`; with `code`, only code.
pub fn replaced(objects: &[(&Object<'_>, &Old)], code: bool) -> Spans {
    Spans::new(
        (objects.iter())
            .flat_map(|(_, old)| old.replaced())
            .filter(|&&(_, _, executable)| executable || !code)
            .map(|&(start, size, _)| (start, size)),
    )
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
            let left = self.end.saturating_sub(self.next);
            return Err(format!("a patch segment is full: {size} bytes asked at {at:#x}, where {left} are left"));
        }
        self.next = at + size;
        Ok(at)
    }
}
pub struct Areas {
    pub code: Cursor,
    pub rodata: Cursor,
    pub data: Cursor,
    /// Room the loader protects once it has relocated it; none has no end.
    pub relro: Cursor,
    /// Where that room starts: the full link's own slots end there.
    pub room: u64,
}
pub struct Options<'a> {
    pub name_keys: &'a bald_input_name::NameHashKeys,
    pub hidden_call_targets: &'a bald_elf_replace_state::calls::Proof,
    pub fixed_local: &'a FxHashSet<Vec<u8>>,
    pub call_all_fixed: bool,
    pub gc: bool,
    pub pie: bool,
    pub relax: bool,
    pub lld: bool,
    /// When the patch rebuilds the dynamic symbol table for the names the
    /// changed objects define more or fewer: the ones it adds, which section
    /// GC keeps as it keeps every export.
    pub exports: Option<FxHashSet<Vec<u8>>>,
    /// An object's sections are in the image in the order it has them: the
    /// link neither sorts nor shuffles them.
    pub several: bool,
    /// Imports the patch adds to the image, as it numbers them.
    pub imports: Vec<(Vec<u8>, bald_elf_replace_image::Import)>,
    /// Globals the changed objects may stop defining: nothing else uses them.
    pub unused: FxHashSet<Vec<u8>>,
    /// The output is a shared library: its default-visibility exports may
    /// be defined by whatever is loaded before it. With the names the
    /// patch newly exports, as it numbers them.
    pub shared: Option<Vec<(Vec<u8>, bald_elf_replace_image::Import)>>,
    /// Names at addresses folding made other sections' too whose
    /// definitions are known to differ from what is there: they move.
    pub unfold: FxHashSet<Vec<u8>>,
    /// Set to lay the thread-local template out afresh: each object's place
    /// in the link's order, for those that have thread-local data. Every
    /// object of the link that has or reads such data is among `objects`.
    pub template: Option<Vec<Option<u64>>>,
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
    /// Sections at an address folding made other sections' too, taken to be
    /// what they were: nothing is written there, and the patch holds only
    /// if their bytes, relocated, are the image's.
    pub verify: Vec<usize>,
}
/// A GOT slot a patch adds, and what it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Address(u64),
    Absolute(u64),
    Import(u32),
    /// A thread-local import's offset from the thread pointer.
    ThreadImport(u32),
}
pub struct Plan {
    pub gnu_calls: Vec<Vec<(u32, u64, u64)>>,
    pub gnu_call_deltas: Vec<(u32, i32, Option<bald_elf_replace_state::calls::Identity>)>,
    pub gnu_calls_changed: bool,
    pub gnu_called: Vec<(Vec<u8>, bool)>,
    /// A pinned name changed objects: later edits must prove storage ownership.
    pub shared_ownership: bool,
    pub objects: Vec<Laid>,
    /// `jmp rel32`s at pinned addresses whose functions moved: (at, to).
    pub thunks: Vec<(u64, u64)>,
    /// `jmp *slot(%rip)` stubs for direct calls to imports: (at, slot).
    pub stubs: Vec<(u64, u64)>,
    pub slots: Vec<(u64, Slot)>,
    /// How many of `stubs` and `slots` each object and those before it
    /// have: each object's are its own, and go when it is laid out again.
    pub owned: Vec<(usize, usize)>,
    /// The old loaded ranges no section uses any more.
    pub freed: Vec<(u64, u64, bool)>,
    /// The names each object defines, for the next patch's pinning.
    pub defined: Vec<FxHashMap<Vec<u8>, Pinned>>,
    /// Pinned data the patch moves, which no thunk forwards: each name,
    /// with the address and room it had. Whatever refers to one must be
    /// laid out again.
    pub moved: Vec<(Vec<u8>, u64, u64)>,
    /// A changed object's thread-local data does not go where it was: the
    /// plan is unfinished, and the template needs laying out afresh.
    pub retemplate: bool,
    /// The template the plan laid out afresh, and each thread-local
    /// section's address in it, by object and section.
    pub template: Option<bald_elf_replace_tls::Rebuilt>,
    pub(crate) thread_local: FxHashMap<(usize, usize), u64>,
    /// The image's slots for exported thread-locals that the objects read.
    pub thread_slots: FxHashSet<u64>,
    /// A shared library's own slots that a template laid out afresh refills.
    pub thread_own: Vec<bald_elf_replace_tls::Own>,
    /// Each object's accesses to thread-locals through the loader
    /// (`bald_elf_replace_tls::uses`, and the accesses it is of).
    pub thread_uses: Vec<(u64, Vec<bald_elf_replace_tls::Used>)>,
    /// `Options::unfold`, for the layout.
    pub(crate) unfold: FxHashSet<Vec<u8>>,
    pub globals: FxHashMap<Vec<u8>, bald_elf_replace_elf::Symbol>,
    /// A shared library's exports that its own references bind to through
    /// the loader, the ones the patch adds among them.
    pub preemptible: FxHashMap<Vec<u8>, bald_elf_replace_image::Import>,
    pub imports: FxHashMap<Vec<u8>, bald_elf_replace_image::Import>,
}
/// Lay out `objects` (each with where it is now) in `areas`.
pub fn plan(
    image: &Image<'_>,
    objects: &[(&Object<'_>, &Old)],
    areas: &mut Areas,
    options: &Options,
) -> Result<Plan, String> {
    // Patches recognize only exact .eh_frame, unlike full links.
    for (object, old) in objects {
        if old.present.is_none() {
            if old.globals.keys().any(|n| n.contains(&b'@'))
                || object
                    .symbols
                    .iter()
                    .enumerate()
                    .any(|(i, s)| s.in_section() && object.symbol_name(i).contains(&b'@'))
            {
                return Err("versioned definitions need a full binding rebuild".into());
            }
            // One the image had nothing loaded of (a unit that went and is
            // back) is new to it: its notes took no part.
            let loaded = !(old.ranges.is_empty() && old.tls.is_empty() && old.held.is_empty());
            image.check_metadata(&object.elf, old.notes.filter(|_| loaded))?;
        }
        if let Some(i) = (0..object.elf.sections.len()).find(|&i| {
            let name = object.section_name(i);
            name.starts_with(b".eh_frame") && name != b".eh_frame" && object.allocated(i)
        }) {
            return Err(format!(
                "{} holds unwind records a patch does not read",
                String::from_utf8_lossy(object.section_name(i))
            ));
        }
    }
    let names = bald_elf_replace_copies::names_of(objects.iter().map(|(object, _)| *object));
    // Multiple providers require a full link: the image does not record the winner.
    let mut image_globals = FxHashMap::default();
    for (name, symbol) in image.globals(&names) {
        let symbol = symbol.ok_or_else(|| format!("{} has several definitions", String::from_utf8_lossy(&name)))?;
        image_globals.insert(name, symbol);
    }
    for (object, old) in objects {
        let owned = |name: &[u8]| old.globals.get(name).map(|pin| pin.weak);
        bald_elf_replace_object::identity::visibility(object, &image_globals, &owned)?;
    }
    image_globals.retain(|name, _| !options.unused.contains(name));
    let mut imports = image.imports(&names);
    imports.extend(options.imports.iter().cloned());
    let owned = Spans::new((objects.iter()).flat_map(|(_, old)| &old.ranges).map(|&(start, size, _)| (start, size)));
    let in_old = |address: u64| owned.contains(address);
    // Each kept group's signature, so that another object's copy is discarded.
    // The object whose copy the image has keeps it (it defined a global of
    // the group's there): with many laid out again, not the first to come.
    let mut kept_groups: FxHashMap<&[u8], usize> = FxHashMap::default();
    for (k, (object, old)) in objects.iter().enumerate() {
        let mut held = vec![false; object.elf.sections.len()];
        for (i, symbol) in object.symbols.iter().enumerate() {
            if symbol.binding() != bald_elf_types::STB_LOCAL
                && symbol.in_section()
                && old.globals.contains_key(object.symbol_name(i))
                && let Some(held) = held.get_mut(symbol.shndx as usize)
            {
                *held = true;
            }
        }
        for group in object.groups.iter().filter(|group| group.comdat) {
            if group.members.iter().any(|&member| held[member]) {
                kept_groups.entry(group.signature).or_insert(k);
            }
        }
    }
    let mut discarded_sections: Vec<Vec<bool>> = Vec::new();
    for (k, (object, old)) in objects.iter().enumerate() {
        let mut discarded = vec![false; object.elf.sections.len()];
        // What the image lacks of an unchanged object's grouped sections
        // that have bytes, the full link dropped: another object's copy
        // of the group won. It drops them again.
        let dropped = |i: usize| {
            let section = object.elf.sections[i];
            // A merged section is in the image otherwise, and what is in no
            // group is live again by what reaches it, which has not changed.
            let grouped = object.group_of[i].is_some() && section.flags & bald_elf_types::SHF_MERGE == 0;
            let loaded = grouped && section.flags & bald_elf_types::SHF_ALLOC != 0 && section.kind != SHT_NOBITS;
            let was = old.was.as_ref().filter(|_| loaded && section.size != 0 && !object.ignored_by_patch(i));
            was.is_some_and(|was| !was.contains_key(&i))
        };
        for group in &object.groups {
            if !group.comdat {
                continue;
            }
            // A signature folded into another object's twin is this object's
            // still: the fold record names it at the twin's address.
            let elsewhere = !old.globals.contains_key(group.signature)
                && image_globals.get(group.signature).is_some_and(|symbol| !in_old(symbol.value));
            let lost = group.members.iter().any(|&member| dropped(member));
            if lost || elsewhere || *kept_groups.entry(group.signature).or_insert(k) != k {
                for &member in &group.members {
                    discarded[member] = true;
                }
            }
        }
        for (i, discarded) in discarded.iter_mut().enumerate() {
            *discarded |= dropped(i);
        }
        discarded_sections.push(discarded);
    }
    // What a changed object had in a section ordered by place must have
    // its place there again.
    for ((object, old), discarded) in
        objects.iter().zip(&discarded_sections).filter(|((_, old), _)| old.present.is_none())
    {
        let kept: Kept<'_> = (&|i: usize| !discarded[i], options.several);
        for (i, section) in image.elf.sections.iter().enumerate() {
            let name = image.elf.section_name(i).unwrap_or_default();
            let identifier = !name.is_empty()
                && (name[0].is_ascii_alphabetic() || name[0] == b'_')
                && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
            let ordered = matches!(
                section.kind,
                bald_elf_types::SHT_INIT_ARRAY | bald_elf_types::SHT_FINI_ARRAY | bald_elf_types::SHT_PREINIT_ARRAY
            ) || name.starts_with(b".ctors")
                || name.starts_with(b".dtors")
                || name.starts_with(b".init")
                || name.starts_with(b".fini")
                || section.kind == SHT_NOTE
                || section.flags & bald_elf_types::SHF_LINK_ORDER != 0;
            if (ordered || identifier)
                && old.was.is_none()
                && slots(image, object, old, section.kind, kept).is_empty()
                && old.replaced().iter().any(|&(at, size, _)| {
                    size != 0
                        && at < section.addr.saturating_add(section.size)
                        && section.addr < at.saturating_add(size)
                })
            {
                return Err(format!(
                    "a removed contribution belongs to an ordered output section, {}",
                    String::from_utf8_lossy(name)
                ));
            }
        }
    }
    // The names each object defines now.
    let defines: Vec<FxHashSet<&[u8]>> = objects
        .iter()
        .zip(&discarded_sections)
        .map(|((object, _), discarded)| {
            (object.symbols.iter().enumerate())
                .filter(move |(_, symbol)| {
                    symbol.binding() != bald_elf_types::STB_LOCAL
                        && symbol.in_section()
                        && !discarded.get(symbol.shndx as usize).copied().unwrap_or(true)
                })
                .map(move |(i, _)| object.symbol_name(i))
                .collect()
        })
        .collect();
    // A name keeps its address whichever changed object defines it now.
    let mut pinned: FxHashMap<Vec<u8>, Pinned> = FxHashMap::default();
    let mut owner: FxHashMap<&[u8], usize> = FxHashMap::default();
    for (k, (_, old)) in objects.iter().enumerate() {
        for (name, &at) in &old.globals {
            pinned.entry(name.clone()).or_insert(at);
            owner.entry(name.as_slice()).or_insert(k);
        }
    }
    let made: FxHashSet<&[u8]> = defines.iter().flatten().copied().collect();
    for name in pinned.keys() {
        if !made.contains(name.as_slice()) && !options.unused.contains(name) {
            return Err(format!("a changed object no longer defines {}", String::from_utf8_lossy(name)));
        }
    }
    let mut plan = Plan {
        shared_ownership: false,
        gnu_calls: Vec::new(),
        gnu_call_deltas: Vec::new(),
        gnu_calls_changed: false,
        gnu_called: Vec::new(),
        objects: Vec::new(),
        thunks: Vec::new(),
        stubs: Vec::new(),
        slots: Vec::new(),
        owned: Vec::new(),
        freed: Vec::new(),
        defined: Vec::new(),
        moved: Vec::new(),
        retemplate: false,
        template: None,
        thread_local: FxHashMap::default(),
        thread_slots: FxHashSet::default(),
        thread_own: Vec::new(),
        thread_uses: Vec::new(),
        unfold: options.unfold.clone(),
        globals: FxHashMap::default(),
        preemptible: FxHashMap::default(),
        imports: FxHashMap::default(),
    };
    let mut definitions = Vec::with_capacity(objects.len());
    let mut claimed = FxHashSet::default();
    for (k, ((object, _), discarded)) in objects.iter().zip(&discarded_sections).enumerate() {
        // A name the object that had it still defines stays that object's.
        let elsewhere = |name: &[u8]| owner.get(name).is_some_and(|&o| o != k && defines[o].contains(name));
        // A section folded into another's is where that one is, as one
        // the image has of an unchanged object is.
        let old = objects[k].1;
        let present = old.present.as_ref().or(Some(&old.folded).filter(|folded| !folded.is_empty()));
        definitions.push(definitions_of(
            (object, present),
            discarded,
            &pinned,
            &elsewhere,
            &mut claimed,
            (&image_globals, &imports, &image.elf),
            &in_old,
        )?);
    }
    let lives = liveness(objects, &discarded_sections, &definitions, options, image.pie)?;
    let mut reused = bald_elf_replace_spans::Taken::default();
    if let Some(order) = &options.template {
        template(image, objects, order, &lives, areas, &mut plan)?;
    }
    // A section rustc moved to another codegen unit may stay where it was
    // while the unit it left is laid out again too: that unit's places are
    // held free of its pinned names (`bald_elf_replace_own::places`), and
    // every claim is `reused`. (A moved static cost ripgrep 8 ms of round.)
    let released = bald_elf_replace_spans::holding(
        (objects.iter()).flat_map(|(_, old)| old.replaced()).map(|&(start, size, _)| (start, size)),
    );
    for (((object, old), definitions), (live, eh)) in objects.iter().zip(definitions).zip(lives) {
        let laid = lay_out(
            (object, old),
            &pinned,
            definitions,
            live,
            eh,
            areas,
            &mut plan,
            &mut reused,
            (image, options.several, &released),
        )?;
        plan.objects.push(laid);
    }
    if plan.retemplate {
        return Ok(plan);
    }
    plan.shared_ownership = plan
        .defined
        .iter()
        .enumerate()
        .any(|(k, names)| names.keys().any(|name| owner.get(name.as_slice()).is_some_and(|&before| before != k)));
    // What the new layout no longer uses of the old one.
    let reused = reused.holds();
    for (_, old) in objects {
        for &(start, size, executable) in old.replaced() {
            if !reused(start, size) {
                plan.freed.push((start, size, executable));
            }
        }
    }
    if let Some(added) = &options.shared {
        plan.preemptible = image.preemptible(&names);
        plan.preemptible.extend(added.iter().cloned());
    }
    (plan.globals, plan.imports) = (image_globals, imports);
    Ok(plan)
}
/// Lay the thread-local template out afresh, in the room the full link
/// left for relocated data or else the data segment: the objects' live
/// thread-local sections in the link's order.
fn template(
    image: &Image<'_>,
    objects: &[(&Object<'_>, &Old)],
    order: &[Option<u64>],
    lives: &[Live],
    areas: &mut Areas,
    plan: &mut Plan,
) -> Result<(), String> {
    if image.tls.is_none() {
        return Err("the image has no thread-local segment to lay out again".into());
    }
    let mut sections = Vec::new();
    for (k, (object, _)) in objects.iter().enumerate() {
        for (i, section) in object.elf.sections.iter().enumerate() {
            if section.flags & SHF_TLS == 0 || !lives[k].0[i] || object.ignored_by_patch(i) {
                continue;
            }
            let zeroed = section.kind == SHT_NOBITS;
            let name = object.section_name(i);
            if !name.starts_with(if zeroed { b".tbss" } else { b".tdata" }) {
                return Err("thread-local data in a section of its own name needs a full link".into());
            }
            let place =
                order.get(k).copied().flatten().ok_or("a thread-local object's place in the link is unknown")?;
            sections.push(((place, i), k, (zeroed, section.size, section.align)));
        }
    }
    sections.sort_unstable_by_key(|&(key, ..)| key);
    let shapes: Vec<(bool, u64, u64)> = sections.iter().map(|&(_, _, shape)| shape).collect();
    // The last thread-local gone, a full link has no such segment.
    if shapes.is_empty() {
        return Err("the last thread-local data goes, and its segment with it".into());
    }
    let (offsets, laid) = bald_elf_replace_tls::Rebuilt::lay_out(&shapes);
    // Where the loader protects it once relocated, as a full link's is.
    let area = if areas.relro.end != 0 { &mut areas.relro } else { &mut areas.data };
    let start = area.take(laid.initialized.max(1), laid.align)?;
    for (&((_, i), k, _), offset) in sections.iter().zip(offsets) {
        plan.thread_local.insert((k, i), start + offset);
    }
    plan.template = Some(bald_elf_replace_tls::Rebuilt { start, ..laid });
    Ok(())
}
/// Every global name the objects define or use.
/// A provided global: its section, value, whether it is a function and
/// whether weak, and its size.
type Provided = (usize, u64, (bool, bool, u8), u64);
/// Pinned section names and provided globals.
struct Definitions {
    pinned_in: Vec<Vec<(u64, Pinned)>>,
    defined: FxHashMap<Vec<u8>, Provided>,
}
type ImageNames<'m> = (
    &'m FxHashMap<Vec<u8>, bald_elf_replace_elf::Symbol>,
    &'m FxHashMap<Vec<u8>, bald_elf_replace_image::Import>,
    &'m bald_elf_replace_elf::Elf<'m>,
);
fn definitions_of<'o>(
    (object, present): (&Object<'o>, Option<&FxHashMap<usize, u64>>),
    discarded: &[bool],
    pinned: &FxHashMap<Vec<u8>, Pinned>,
    elsewhere: &dyn Fn(&[u8]) -> bool,
    claimed: &mut FxHashSet<&'o [u8]>,
    (image_globals, imports, output): ImageNames<'_>,
    in_old: &dyn Fn(u64) -> bool,
) -> Result<Definitions, String> {
    let mut pinned_in: Vec<Vec<(u64, Pinned)>> = vec![Vec::new(); object.elf.sections.len()];
    let mut defined = FxHashMap::default();
    for (i, symbol) in object.symbols.iter().enumerate() {
        if symbol.binding() == bald_elf_types::STB_LOCAL || !symbol.in_section() {
            continue;
        }
        if symbol.kind() == bald_elf_types::STT_GNU_IFUNC {
            return Err("a changed object defines an indirect function".into());
        }
        let section = symbol.shndx as usize;
        if discarded.get(section).copied().unwrap_or(true) {
            continue;
        }
        let name = object.symbol_name(i);
        // Unchanged objects keep the image's existing definitions.
        if let Some(&base) = present.and_then(|p| p.get(&section)) {
            let at = base.wrapping_add(symbol.value);
            if image_globals.get(name).is_none_or(|g| g.value == at) && claimed.insert(name) {
                defined.insert(
                    name.to_vec(),
                    (
                        section,
                        symbol.value,
                        (symbol.kind() == STT_FUNC, symbol.binding() == STB_WEAK, symbol.visibility()),
                        symbol.size,
                    ),
                );
            }
            continue;
        }
        // Another changed object's copy, or an earlier one's, wins; input
        // order, which a patch does not know, picks between weak ones.
        let weak_owner = elsewhere(name) && pinned.get(name).is_some_and(|pinned| pinned.weak);
        if elsewhere(name) || !claimed.insert(name) {
            if symbol.binding() != STB_WEAK || weak_owner {
                let why = if weak_owner {
                    "has weak definitions in two changed objects"
                } else {
                    "is defined by two changed objects"
                };
                return Err(format!("{} {why}", String::from_utf8_lossy(name)));
            }
            continue;
        }
        if let Some(&pinned) = pinned.get(name) {
            bald_elf_replace_object::identity::binding(*symbol, image_globals.get(name), pinned.weak)?;
            // A definition that is hidden no longer, or is now: a full link
            // decides again what the name is to the rest of the image.
            if pinned.visibility.is_some_and(|was| was != symbol.visibility()) {
                return Err(format!(
                    "a global visibility transition needs a full link: {}",
                    String::from_utf8_lossy(name)
                ));
            }
            pinned_in[section].push((symbol.value, pinned));
        } else if let Some(other) = image_globals.get(name) {
            if !in_old(other.value) {
                if symbol.binding() != STB_WEAK {
                    return Err(format!(
                        "{} is defined by another object too, at {:#x}",
                        String::from_utf8_lossy(name),
                        other.value
                    ));
                }
                // Input order selects weak copies; COMDAT copies share one definition.
                let grouped = (object.groups.iter()).any(|group| group.comdat && group.members.contains(&section));
                let identical = || bald_elf_replace_copies::identical(object, section, symbol, other, output);
                // A definition the image holds as a local does not show its strength.
                if matches!(other.binding(), STB_WEAK | bald_elf_types::STB_LOCAL) && !grouped && !identical() {
                    return Err(format!(
                        "a new weak definition of {} may change input-order resolution",
                        String::from_utf8_lossy(name)
                    ));
                }
                // A weak copy loses to the image's strong definition.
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
            (
                section,
                symbol.value,
                (symbol.kind() == STT_FUNC, symbol.binding() == STB_WEAK, symbol.visibility()),
                symbol.size,
            ),
        );
    }
    let mut aliases = FxHashMap::default();
    for (section, names) in pinned_in.iter().enumerate() {
        for &(value, pinned) in names {
            let at = (section, value);
            // A thread-local's address is the template's, which other
            // sections share.
            let thread_local = object.elf.sections[section].flags & SHF_TLS != 0;
            // An empty section (a function of no code) is where the next
            // one starts, and names nothing of its own.
            if object.elf.sections[section].size == 0 {
                continue;
            }
            if aliases.insert((pinned.address, thread_local), at).is_some_and(|previous| previous != at) {
                return Err("pinned aliases no longer identify the same definition".into());
            }
        }
    }
    Ok(Definitions { pinned_in, defined })
}
/// An object's live sections, and its unwind records for them.
type Live = (Vec<bool>, Option<Selected>);
/// Live sections from `roots`, their unwind records and reachable exception tables.
fn live_from(
    (object, old): (&Object<'_>, &Old),
    discarded: &[bool],
    roots: Vec<usize>,
    pic: bool,
) -> Result<Live, String> {
    let sections = object.elf.sections.len();
    let eh_section = (0..sections).find(|&i| object.section_name(i) == b".eh_frame");
    // An unchanged object's sections the image has are there already.
    let present = |section: usize| old.present.as_ref().is_some_and(|p| p.contains_key(&section));
    let skip = |section: usize| discarded[section] || Some(section) == eh_section || present(section);
    let mut live = object.live(roots, &skip);
    let Some(eh_index) = eh_section else {
        return Ok((live, None));
    };
    loop {
        let selected = select(object, eh_index, &|section| live.get(section).copied().unwrap_or(false), pic)?;
        let missing: Vec<usize> = (selected.lsdas.iter().copied()).filter(|&lsda| !live[lsda]).collect();
        if missing.is_empty() {
            return Ok((live, Some(selected)));
        }
        let roots: Vec<usize> = (0..sections).filter(|&i| live[i]).chain(missing).collect();
        live = object.live(roots, &skip);
    }
}
/// The object's unwind records for the functions of the sections `live` takes.
fn select(object: &Object<'_>, eh_index: usize, live: &dyn Fn(usize) -> bool, pic: bool) -> Result<Selected, String> {
    let data = object.elf.bytes(eh_index).ok_or("a bad .eh_frame")?;
    let section_of = |rela: &bald_elf_replace_elf::Rela| {
        let symbol = object.symbols.get(rela.sym as usize)?;
        symbol.in_section().then_some(symbol.shndx as usize)
    };
    bald_elf_replace_eh::select(data, &object.relocations_of(eh_index), &section_of, live, pic)
}
/// Live sections, including definitions used by other changed objects' live sections.
fn liveness(
    objects: &[(&Object<'_>, &Old)],
    discarded: &[Vec<bool>],
    definitions: &[Definitions],
    options: &Options,
    pic: bool,
) -> Result<Vec<Live>, String> {
    let mut roots: Vec<Vec<usize>> = Vec::with_capacity(objects.len());
    for (k, (object, old)) in objects.iter().enumerate() {
        let mut exported = vec![false; object.elf.sections.len()];
        for (name, &(section, _, _, _)) in &definitions[k].defined {
            exported[section] |= options.exports.as_ref().is_some_and(|added| added.contains(name));
        }
        roots.push(
            (0..object.elf.sections.len())
                .filter(|&i| !object.ignored_by_patch(i) && !discarded[k][i] && old.present.is_none())
                .filter(|&i| {
                    !options.gc
                        || !definitions[k].pinned_in[i].is_empty()
                        || exported[i]
                        || object.elf.sections[i].flags & SHF_GNU_RETAIN != 0
                        || object.ordered(i)
                        || {
                            let name = object.section_name(i);
                            !name.is_empty()
                                && (name[0].is_ascii_alphabetic() || name[0] == b'_')
                                && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        }
                        || object.elf.sections[i].kind == SHT_NOTE
                })
                .collect(),
        );
    }
    let mut definers: FxHashMap<&[u8], (usize, usize)> = FxHashMap::default();
    for (k, definitions) in definitions.iter().enumerate() {
        for (name, &(section, _, _, _)) in &definitions.defined {
            definers.entry(name.as_slice()).or_insert((k, section));
        }
    }
    let uses = |k: usize, section: usize, ask: bald_elf_replace_settle::Ask<'_>| {
        let object = objects[k].0;
        for rela in object.applied_relocations_of(section) {
            let index = rela.sym as usize;
            if object.symbols.get(index).is_none_or(|symbol| symbol.binding() == bald_elf_types::STB_LOCAL) {
                continue;
            }
            if let Some(&(j, at)) = definers.get(object.symbol_name(index))
                && j != k
                && !(objects[j].1.present.as_ref()).is_some_and(|p| p.contains_key(&at))
            {
                ask(j, at);
            }
        }
    };
    bald_elf_replace_settle::settle(
        roots,
        &bald_elf_replace_settle::Kept {
            keep: &|k, roots| live_from(objects[k], &discarded[k], roots.to_vec(), pic),
            sections: &|k| objects[k].0.elf.sections.len(),
            has: &|live: &Live, section| live.0[section],
            uses: &uses,
            whole: &|_, _, _| {},
        },
    )
}
#[allow(clippy::too_many_arguments)]
fn lay_out(
    (object, old): (&Object<'_>, &Old),
    pinned: &FxHashMap<Vec<u8>, Pinned>,
    definitions: Definitions,
    mut live: Vec<bool>,
    eh: Option<Selected>,
    areas: &mut Areas,
    plan: &mut Plan,
    reused: &mut bald_elf_replace_spans::Taken,
    (image, several, released): (&Image<'_>, bool, &dyn Fn(u64, u64) -> bool),
) -> Result<Laid, String> {
    let sections = object.elf.sections.len();
    let eh_section = (0..sections).find(|&i| object.section_name(i) == b".eh_frame");
    let Definitions { pinned_in, defined } = definitions;
    if pinned_in
        .iter()
        .any(|pins| bald_elf_replace_object::aliases::conflict(pins.iter().map(|&(value, pin)| (value, pin.address))))
    {
        return Err("new aliases had distinct addresses in the image".into());
    }
    let identity = bald_elf_replace_object::identity::Proof::default();
    let k = plan.objects.len();
    if old.present.is_none() && plan.template.is_none() {
        let owned = (old.ranges.as_slice(), old.tls.as_slice());
        plan.retemplate |= bald_elf_replace_tls::same_template(object, &live, owned, image, old.tls_shape).is_err();
    }
    // Pinned sections that still fit need no inventory of unnamed places.
    let mut own = std::cell::LazyCell::new(|| {
        bald_elf_replace_own::places(&image.elf, old.replaced(), old.globals.values().map(|pin| pin.address))
    });
    // An initializer section that is laid out is one the link has: each
    // goes where the object's had its place among the others'.
    let kinds = [bald_elf_types::SHT_INIT_ARRAY, bald_elf_types::SHT_FINI_ARRAY, bald_elf_types::SHT_PREINIT_ARRAY];
    let arrays: Vec<(u64, usize)> =
        kinds.iter().flat_map(|&kind| slots(image, object, old, kind, (&|i| live[i], several))).collect();
    let mut address = vec![None; sections];
    let owns = bald_elf_replace_spans::holding(old.ranges.iter().map(|&(at, size, _)| (at, size)));
    let mut verify = Vec::new();
    let mut moved = vec![false; sections];
    let mut left: FxHashSet<(usize, u64)> = FxHashSet::default();
    for i in 0..sections {
        // What an unchanged object has in the image stays as it is.
        if let Some(&at) = old.present.as_ref().and_then(|p| p.get(&i)) {
            address[i] = Some(at);
            live[i] = false;
            continue;
        }
        // So does what the link folded into another object's section,
        // while it is still what is there: what it refers to may have moved.
        let unfolded = |i: usize| defined.iter().any(|(name, &(at, ..))| at == i && plan.unfold.contains(name));
        if let Some(&at) = old.folded.get(&i).filter(|_| !unfolded(i)) {
            (address[i], live[i]) = (Some(at), true);
            verify.push(i);
            continue;
        }
        if !live[i] || object.ignored_by_patch(i) {
            live[i] &= !object.ignored_by_patch(i);
            continue;
        }
        let section = object.elf.sections[i];
        if section.flags & SHF_TLS != 0 {
            if old.present.is_some() {
                return Err("an unchanged object's thread-local data would be added".into());
            }
            let pins: Vec<(u64, u64, u64)> = (pinned_in[i].iter()).map(|&(v, p)| (v, p.address, p.room)).collect();
            let owned: Vec<(u64, u64, bool)> =
                (old.ranges.iter().copied()).chain(old.tls.iter().map(|&(at, size)| (at, size, false))).collect();
            // In the template laid out afresh, or where it was; and if it
            // has no place there, the template is to be laid out afresh.
            let placed = plan.thread_local.get(&(k, i)).copied().filter(|_| plan.template.is_some());
            let placed = placed.or_else(|| bald_elf_replace_tls::place(object, i, &owned, &pins, image).ok());
            plan.retemplate |= placed.is_none();
            address[i] = Some(placed.unwrap_or(0));
            continue;
        }
        let name = object.section_name(i);
        let identifier = !name.is_empty()
            && (name[0].is_ascii_alphabetic() || name[0] == b'_')
            && name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_');
        // What an unchanged object has in a section ordered by place is
        // the same size, and goes where it is.
        let arrayed = matches!(
            section.kind,
            bald_elf_types::SHT_INIT_ARRAY | bald_elf_types::SHT_FINI_ARRAY | bald_elf_types::SHT_PREINIT_ARRAY
        );
        let was = old.was.as_ref().and_then(|was| was.get(&i)).copied();
        // So does a section others were folded into: the bytes are theirs.
        let held = |at: u64| old.held.iter().any(|&(start, size)| start <= at && at - start < size.max(1));
        if let Some(at) = was.filter(|&at| arrayed || object.ordered(i) || identifier || held(at)) {
            address[i] = Some(at);
            reused.push((at, section.size));
            continue;
        }
        // An array of initializers keeps its place among the others'.
        if let Some(&(at, _)) = arrays.iter().find(|&&(_, section)| section == i) {
            address[i] = Some(at);
            reused.push((at, section.size));
            continue;
        }
        // So is one that follows another section's place.
        if object.ordered(i) || identifier || section.flags & bald_elf_types::SHF_LINK_ORDER != 0 {
            return Err(format!(
                "{} is ordered by its place in the image",
                String::from_utf8_lossy(object.section_name(i))
            ));
        }
        let zeroed = section.kind == SHT_NOBITS || object.section_name(i).starts_with(b".bss");
        if old.present.is_some() && section.flags & SHF_WRITE != 0 && zeroed {
            return Err(format!(
                "an unchanged object's writable data would be added: {}",
                String::from_utf8_lossy(object.section_name(i))
            ));
        }
        let executable = section.flags & SHF_EXECINSTR != 0;
        if executable && section.flags & SHF_WRITE != 0 {
            return Err("writable executable sections need a full link".into());
        }
        let shared = pinned_in[i].iter().any(|(_, pinned)| pinned.shared);
        // A definition folding put at an address that is other sections'
        // too is most often what it was: then it stays there, unwritten,
        // and the patch is checked to have the image's bytes for it.
        if let Some(&(value, pinned)) = pinned_in[i].first().filter(|_| shared) {
            let base = pinned.address.wrapping_sub(value);
            let consistent = pinned_in[i].iter().all(|&(v, p)| p.shared && p.address == base.wrapping_add(v));
            if consistent && !unfolded(i) && section.kind != SHT_NOBITS {
                address[i] = Some(base);
                verify.push(i);
                continue;
            }
        }
        if let Some(&(value, pinned)) = pinned_in[i].first().filter(|_| !shared) {
            let base = pinned.address.wrapping_sub(value);
            let consistent = pinned_in[i].iter().all(|&(v, p)| p.address == base.wrapping_add(v));
            let permits = image.elf.segments.iter().any(|segment| {
                segment.kind == bald_elf_types::PT_LOAD
                    && segment.vaddr <= base
                    && base.saturating_add(section.size) <= segment.vaddr.saturating_add(segment.memsz)
                    && (section.flags & SHF_WRITE == 0 || segment.flags & bald_elf_types::PF_W != 0)
                    && (!executable || segment.flags & bald_elf_types::PF_X != 0)
            });
            let owned =
                base.checked_add(section.size).is_some() && (owns(base, section.size) || released(base, section.size));
            let fits = bald_elf_replace_object::identity::protection(object, i, base, &image.elf)
                && consistent
                && owned
                && base % section.align.max(1) == 0
                && permits
                && pinned_in[i].iter().all(|&(v, p)| v <= section.size && section.size - v <= p.room);
            let free = !reused.meets(base, section.size);
            if fits && free {
                address[i] = Some(base);
                reused.push((base, section.size));
                continue;
            }
        }
        // What the loader protects once relocated goes where it does so.
        let area = if executable {
            &mut areas.code
        } else if section.flags & SHF_WRITE != 0 && areas.relro.end != 0 && name.starts_with(b".data.rel.ro") {
            &mut areas.relro
        } else if section.flags & SHF_WRITE != 0 {
            &mut areas.data
        } else {
            &mut areas.rodata
        };
        // Where the object had such a section that no name pins, or new room.
        let kinds = bald_elf_replace_own::kinds(object, i);
        let again = if zeroed || section.size == 0 { None } else { own.take(kinds, section.size, section.align) };
        let at = match again {
            Some(at) => at,
            None => area.take(section.size, section.align)?,
        };
        if again.is_some() {
            reused.push((at, section.size));
        }
        address[i] = Some(at);
        // A function leaves a jump where it was. One that cannot (no room, or
        // its address is known otherwise than by its name) moves as data does
        // and its users are laid out again (`left`); so does all once folded.
        let (thunk_size, mut jumps) = (image.thunk_size(), Vec::new());
        let mut jump = |&(value, pinned): &(u64, Pinned)| {
            // Another name of the same function (a constructor's two) shares its jump.
            let (here, far) = ((pinned.address, value), |a: u64| a.abs_diff(pinned.address) >= thunk_size);
            let apart = |&(a, v): &(u64, u64)| (a, v) == here || far(a);
            let clear = !reused.meets(pinned.address, thunk_size) && jumps.iter().all(apart);
            jumps.push((pinned.address, value));
            (pinned.function && executable && pinned.room >= thunk_size && clear)
                && pinned.address.wrapping_sub(value) % section.align.max(1) == 0
                && identity.prove(object, i, value).is_ok()
        };
        moved[i] = shared || old.folded.contains_key(&i);
        let jumped: Vec<bool> = pinned_in[i].iter().map(|pin| !moved[i] && jump(pin)).collect();
        for (&(value, pinned), jumped) in pinned_in[i].iter().zip(jumped).filter(|_| !moved[i]) {
            if jumped && !reused.meets(pinned.address, thunk_size) {
                plan.thunks.push((pinned.address, at + value));
                reused.push((pinned.address, thunk_size));
            } else if !jumped {
                left.insert((i, value));
            }
        }
    }
    let mut names = FxHashMap::default();
    for (name, (section, value, (function, weak, visibility), size)) in defined {
        let Some(base) = address.get(section).copied().flatten() else {
            continue;
        };
        // Pinned names keep their address; new and moved ones follow their section.
        let pin = pinned.get(&name);
        // What is left at a shared address is the other sections'.
        let goes = moved[section] || left.contains(&(section, value));
        if let Some(pin) = pin.filter(|_| goes) {
            plan.moved.push((name.clone(), pin.address, if pin.shared { 0 } else { pin.room }));
        }
        // A new name of a function that left a jump is the jump's too: the
        // function has one address, whichever name asks for it.
        let pin = pin.or_else(|| pinned_in[section].iter().find(|(v, _)| *v == value).map(|(_, p)| p));
        // So does every name of a template laid out afresh.
        let afresh = plan.template.is_some() && object.elf.sections[section].flags & SHF_TLS != 0;
        let (address, room) = pin
            .filter(|_| !goes && !afresh)
            .map_or((base + value, object.elf.sections[section].size.saturating_sub(value)), |p| (p.address, p.room));
        let shared = pin.is_some_and(|pin| pin.shared) && !goes && !afresh;
        names.insert(name, Pinned { address, room, function, size, weak, visibility: Some(visibility), shared });
    }
    plan.defined.push(names);
    // Their unwind records are the image's already.
    let eh = match eh_section.filter(|_| !verify.is_empty() && eh.is_some()) {
        Some(index) => Some(select(object, index, &|section| live[section] && !verify.contains(&section), image.pie)?),
        None => eh,
    };
    Ok(Laid { live, address, targets: Vec::new(), eh, eh_section, verify })
}
