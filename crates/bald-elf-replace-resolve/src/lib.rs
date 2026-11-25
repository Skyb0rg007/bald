//! What each symbol a changed object's live relocations use resolves to,
//! with the stubs and GOT slots imports and unrelaxable loads need.
mod bounds;
pub mod kept;
use bald_elf_replace_arch::Machine;
use bald_elf_replace_elf::Symbol;
use bald_elf_replace_image::{Image, Import};
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Areas, Old, Options, Plan, Slot};
use bald_elf_replace_reloc::{Context, Target, ThreadUse};
use bald_elf_types::{SHF_EXECINSTR, SHN_ABS, SHN_COMMON, SHN_UNDEF, STB_LOCAL, STB_WEAK, STT_GNU_IFUNC, STT_SECTION};
use rayon::slice::ParallelSliceMut as _;
use rustc_hash::{FxHashMap, FxHashSet};
pub fn resolve(
    image: &Image<'_>,
    objects: &[(&Object<'_>, &Old)],
    areas: &mut Areas,
    options: &Options,
    plan: &mut Plan,
) -> Result<(), String> {
    let machine = image.machine.ok_or("the image's machine is not re-placed")?;
    let (image_globals, mut imports) = (std::mem::take(&mut plan.globals), std::mem::take(&mut plan.imports));
    // A slot an earlier patch made for one of these objects goes with the
    // object's old layout: it is not one to read again.
    let gone = bald_elf_replace_plan::replaced(objects, false);
    // Nor is one an earlier patch made for another object: it is that
    // object's, and goes when the object changes again, with whatever
    // still read it (a library's function then loaded a null address).
    // Only the link's own slots are every object's: its tables', below
    // the room it left for a patch's.
    let tables = [b".got".as_slice(), b".got.plt"].map(|name| image.elf.find(name).map(|i| image.elf.sections[i]));
    let (room, end) = (areas.room, areas.relro.end);
    let linked = |at: u64| {
        (room == 0 || at < room || at >= end)
            && tables.iter().flatten().any(|table| table.addr <= at && at - table.addr < table.size)
    };
    for import in imports.values_mut().chain(plan.preemptible.values_mut()) {
        for slot in [&mut import.got, &mut import.plt_got, &mut import.thread_got] {
            *slot = slot.filter(|&at| !gone.contains(at) && linked(at));
        }
    }
    // A slot the loader binds on a function's first call holds its entry's
    // address until then: it serves a call, not what reads the address.
    let now = |dynamic: &bald_elf_replace_image::Dynamic| {
        let flag = |tag: i64, bit: u64| dynamic.get(tag as u64).is_some_and(|(_, flags)| flags & bit != 0);
        dynamic.get(bald_elf_types::DT_BIND_NOW as u64).is_some()
            || flag(bald_elf_types::DT_FLAGS, bald_elf_types::DF_BIND_NOW)
            || flag(bald_elf_types::DT_FLAGS_1, bald_elf_types::DF_1_NOW)
    };
    let lazy: FxHashSet<u64> = (imports.values().chain(plan.preemptible.values()))
        .filter(|_| !image.dynamic.as_ref().is_some_and(now))
        .filter_map(|import| import.plt_got)
        .collect();
    // The names the image exports protected, and whether a symbol is one
    // of them or would be: defined protected by its object, or seen so.
    let mut guarded: FxHashSet<&[u8]> = (image.dynsym.into_iter())
        .flat_map(|table| image.elf.symbols(table).unwrap_or_default().into_iter().map(move |symbol| (table, symbol)))
        .filter(|(_, symbol)| symbol.shndx != u32::from(SHN_UNDEF) && symbol.visibility() == 3)
        .filter_map(|(table, symbol)| image.elf.symbol_name(table, symbol))
        .collect();
    // And those the edit adds: another changed object than the one that
    // defines such a name sees no more of it than that it is not its own.
    for (object, _) in objects {
        let defines =
            |symbol: &Symbol| symbol.binding() != STB_LOCAL && symbol.in_section() && symbol.visibility() == 3;
        let added = (0..object.symbols.len()).filter(|&index| defines(&object.symbols[index]));
        guarded.extend(added.map(|index| object.symbol_name(index)));
    }
    let protected = |name: &[u8], symbol: Symbol| symbol.visibility() == 3 || guarded.contains(name);
    let (image_globals, imports) = (&image_globals, &imports);
    let context = Context {
        pie: options.pie,
        shared: options.shared.is_some(),
        relax: options.relax,
        lld: options.lld,
        thread_pointer: bald_elf_replace_tls::thread_pointer(
            image,
            plan.template,
            options.lld,
            options.shared.is_some(),
        ),
    };
    let escaped_data = std::cell::OnceCell::new();
    let held = std::cell::OnceCell::new();
    // Each name's definition among the changed objects, the first that has
    // one: looked up once for a name, not in every object's names in turn
    // (a name of a hundred bytes was hashed for each of 42 objects).
    let mut defined: FxHashMap<Vec<u8>, bald_elf_replace_plan::Pinned> = FxHashMap::default();
    for (name, pinned) in plan.defined.iter().flatten() {
        defined.entry(name.clone()).or_insert(*pinned);
    }
    // Where the jump at a moved function's old address goes.
    let bodies: FxHashMap<u64, u64> =
        if machine.calls_bodies() { plan.thunks.iter().copied().collect() } else { FxHashMap::default() };
    // A GNU link reads a thread-local its dynamic image exports through
    // a slot the loader fills, wherever the access allows one.
    let call_metadata =
        !options.lld && options.pie && options.shared.is_none() && image.symtab.is_some() && !options.call_all_fixed;
    let mut call_deltas = Vec::new();
    // Each hidden target called, by its identity: a first call to one is
    // the patch's to localize.
    let mut called: FxHashMap<(u32, u64, u64), Vec<u8>> = FxHashMap::default();
    let identity = |name: &[u8]| {
        (
            name.len() as u32,
            bald_input_name::name_bytes_hash(name),
            bald_input_name::name_confirm(options.name_keys, name),
        )
    };
    let exported = if options.lld || !machine.exported_thread_slots() {
        FxHashMap::default()
    } else {
        exported_thread_locals(image, objects, machine)
    };
    // The protected exports whose addresses a GNU link of a shared library
    // has the loader give, in the slots and words that hold them. An object
    // that took one's address may have been the last to: a full link then
    // tells the loader nothing of it, and an object that still takes it is
    // a full link's below.
    if let (false, Some(_), Some(table)) = (options.lld, &options.shared, image.dynsym) {
        let strings = image.elf.bytes(image.elf.sections[table].link as usize).unwrap_or_default();
        let symbols = image.elf.bytes(table).unwrap_or_default();
        // (Each bound entry's symbol alone is read: a library has a hundred thousand.)
        let given = |rela: &bald_elf_replace_elf::Rela| {
            let symbol = Symbol::read(symbols, rela.sym as usize * bald_elf_replace_elf::SYMBOL_SIZE)?;
            let protected = rela.sym != 0 && symbol.in_section() && symbol.visibility() == 3;
            bald_elf_replace_elf::string(strings, symbol.name).filter(|_| protected).map(identity)
        };
        let kinds = machine.kinds();
        let bound =
            (image.dynamic_relocations().iter()).filter(|rela| [kinds.symbolic, kinds.glob_dat].contains(&rela.kind));
        let given: FxHashSet<(u32, u64, u64)> = bound.filter_map(given).collect();
        let took = |old: &Old| old.present.is_none() && old.addressed.iter().any(|name| given.contains(name));
        if !given.is_empty() && objects.iter().any(|(_, old)| took(old)) {
            return Err("an edited object took the address of a protected export, which the loader gave".into());
        }
    }
    // The slots a shared library's link made for its thread-local accesses.
    let thread_slots = std::cell::OnceCell::new();
    let mut refills = bald_elf_replace_tls::Refills::default();
    let named = std::cell::OnceCell::new();
    plan.thread_uses.clear();
    for (k, (object, old)) in objects.iter().enumerate() {
        let mut thread_uses = Vec::new();
        let mut calls = if old.present.is_some() { old.gnu_calls.clone() } else { Vec::new() };
        // An object's stubs and slots are its own: laid out again, it
        // leaves none behind that another object reads.
        let mut stubs: FxHashMap<Vec<u8>, u64> = FxHashMap::default();
        let mut slots: FxHashMap<Vec<u8>, u64> = FxHashMap::default();
        let mut targets: Vec<Option<Target>> = vec![None; object.symbols.len()];
        let laid = &plan.objects[k];
        let mut used: Vec<(usize, Vec<bald_elf_replace_elf::Rela>)> = (0..object.elf.sections.len())
            .filter(|&i| laid.live[i])
            .map(|i| (i, object.applied_relocations_of(i)))
            .collect();
        if let (Some(eh), Some(section)) = (&laid.eh, laid.eh_section) {
            used.push((section, eh.relocations.clone()));
        }
        for (_, relocations) in &used {
            for rela in relocations {
                let index = rela.sym as usize;
                if targets.get(index).is_some_and(Option::is_some) {
                    continue;
                }
                // RISC-V marks padding with a relocation that names no
                // symbol: it reads no address.
                if index == 0 && machine.marks_padding() {
                    targets[0] = Some(Target { absolute: true, ..Target::default() });
                    continue;
                }
                let mut target = symbol_target(k, index, objects, plan, image_globals, (&defined, imports), &|| {
                    *escaped_data.get_or_init(|| bounds::escaped(image, objects, plan))
                })?;
                target.got = target.got.filter(|slot| !lazy.contains(slot));
                // A function of this object's own that moved: its calls
                // to it are bound to the body.
                let own = || plan.defined[k].get(object.symbol_name(index));
                if !bodies.is_empty() && target.import.is_none() && object.symbols[index].binding() != STB_LOCAL {
                    target.body = own().and_then(|pinned| bodies.get(&pinned.address)).copied();
                }
                *targets.get_mut(index).ok_or("a relocation names no symbol")? = Some(target);
            }
        }
        // Direct calls to imports go through stubs; unrelaxable GOT loads
        // need slots.
        for (section, relocations) in &used {
            let bytes = object.elf.bytes(*section).ok_or("a section is malformed")?;
            let executable = object.elf.sections[*section].flags & SHF_EXECINSTR != 0;
            for rela in relocations {
                let index = rela.sym as usize;
                let name = object.symbol_name(index).to_vec();
                let Some(target) = targets[index].as_mut() else {
                    continue;
                };
                // A shared library's code reaches a thread-local through
                // slots the loader fills, which its link made one of for
                // each access some object has. A patch reads those, and
                // makes none: an access with no slot is one the link did
                // not have.
                if let (Some(kind), true) = (machine.thread_use(rela.kind), options.shared.is_some()) {
                    let made = thread_slots.get_or_init(|| bald_elf_replace_tls::slots(image, &linked));
                    let global = object.symbols[index].binding() != STB_LOCAL;
                    // (The library's own variable is told by where it is
                    // in its block, the image's or the one laid out afresh.)
                    let own = context.thread_pointer.filter(|_| target.import.is_none() && !target.weak_undefined);
                    let at = own.and_then(|start| target.address.checked_sub(start));
                    let bound = global && made.named.contains(name.as_slice()) && kind != ThreadUse::LocalDynamic;
                    let slot = if plan.template.is_none() || bound || kind == ThreadUse::LocalExec {
                        made.of(kind, global.then_some(name.as_slice()), at)
                    } else {
                        // (Room for one the link made none for is the patch's.)
                        let area = if areas.relro.end != 0 { &mut areas.relro } else { &mut areas.data };
                        refills.take(made, kind, at, &mut |bytes| area.take(bytes, 8))?
                    };
                    // (One name read two ways has a slot of each kind.)
                    let Some(slot) = slot.filter(|&slot| target.got.is_none_or(|got| got == slot)) else {
                        let name = String::from_utf8_lossy(&name);
                        return Err(format!("the link made no slot for this access to the thread-local {name}"));
                    };
                    target.got = Some(slot);
                    plan.thread_slots.insert(slot);
                    thread_uses.push(bald_elf_replace_tls::used(kind, global.then(|| identity(&name)), rela.sym));
                    continue;
                }
                if call_metadata
                    && object.allocated(*section)
                    && object.symbols[index].binding() != STB_LOCAL
                    && machine.gnu_localizing_call(rela.kind)
                    && (target.gnu_hidden
                        || target.gnu_localized && options.hidden_call_targets.contains(&identity(&name)))
                    && !options.fixed_local.contains(&name)
                {
                    calls.push(identity(&name));
                    called.entry(identity(&name)).or_insert_with(|| name.clone());
                }
                // A GNU link leaves the address of a shared library's
                // protected export to the loader, in the word or the slot
                // that holds it, though calls go to it directly. A patch
                // gives the address itself, so such a reference takes a
                // full link.
                let guarded = !options.lld && options.shared.is_some() && target.import.is_none();
                if guarded && machine.takes_address(rela.kind) && protected(&name, object.symbols[index]) {
                    let name = String::from_utf8_lossy(&name);
                    return Err(format!("a full link has the loader give the address of {name}, a protected export"));
                }
                let import = target.import.and_then(|_| imports.get(&name).or_else(|| plan.preemptible.get(&name)));
                let import = import.copied();
                let import = import.as_ref();
                if let Some(import) = import
                    && machine.calls(rela.kind, executable, bytes, rela.offset)?
                {
                    if let Some(address) = import.plt {
                        target.address = address;
                        continue;
                    }
                    let stub = match stubs.get(&name) {
                        Some(&stub) => stub,
                        None if machine.publishes_entries(options.lld, options.pie) && options.shared.is_none() => {
                            return Err("a call to an import without a procedure linkage entry needs the one a \
                                        full link publishes"
                                .into());
                        }
                        None => {
                            let slot = match import.plt_got.or(import.got) {
                                Some(slot) => slot,
                                None => slot_for(&mut slots, &name, areas, plan, Slot::Import(import.index))?,
                            };
                            let at = areas.code.take(machine.stub_size(), 8)?;
                            plan.stubs.push((at, slot));
                            stubs.insert(name.clone(), at);
                            at
                        }
                    };
                    target.address = stub;
                    continue;
                }
                // A shared library's thread-local is read through a slot the
                // loader fills with its offset, as a full link has it.
                if let Some(import) = import
                    && machine.initial_exec(rela.kind)
                {
                    let key = [name.as_slice(), b"@tpoff"].concat();
                    target.got = Some(match import.thread_got {
                        Some(slot) => slot,
                        None => slot_for(&mut slots, &key, areas, plan, Slot::ThreadImport(import.index))?,
                    });
                    continue;
                }
                if import.is_none()
                    && machine.exported_thread_slots()
                    && object.symbols[index].binding() != STB_LOCAL
                    && (machine.initial_exec(rela.kind) || machine.general_dynamic(rela.kind))
                {
                    let added = options.exports.as_ref().is_some_and(|added| added.contains(&name));
                    let known = exported.get(&name).copied();
                    if (added || known.is_some()) && !machine.initial_exec(rela.kind) {
                        return Err("a general-dynamic access to an exported thread-local needs a full link".into());
                    }
                    if added && known.is_none() {
                        return Err("a new exported thread-local read through the GOT needs a full link".into());
                    }
                    if let Some((sym, slot)) = known {
                        let key = [name.as_slice(), b"@tpoff"].concat();
                        target.got = Some(match slot {
                            Some(slot) if !gone.contains(slot) && linked(slot) => {
                                plan.thread_slots.insert(slot);
                                slot
                            }
                            _ => slot_for(&mut slots, &key, areas, plan, Slot::ThreadImport(sym))?,
                        });
                        continue;
                    }
                }
                // Where no link relaxes an initial-exec access, the image's
                // own variable has a slot too, which holds its offset.
                if import.is_none() && machine.initial_exec_slots() && machine.initial_exec(rela.kind) {
                    if target.weak_undefined {
                        return Err("a thread-local access to an undefined weak name needs a full link".into());
                    }
                    let pointer = context.thread_pointer.ok_or("a thread-local access in an image without TLS")?;
                    let key = format!("{k}:{index}@tpoff").into_bytes();
                    let offset = Slot::Absolute(target.address.wrapping_sub(pointer));
                    target.got = Some(slot_for(&mut slots, &key, areas, plan, offset)?);
                    continue;
                }
                if target.got.is_none()
                    && machine.needs_got(rela.kind, bytes, rela.offset, rela.addend, target, executable, &context)
                {
                    let value = match import {
                        Some(import) => Slot::Import(import.index),
                        None if target.weak_undefined => Slot::Absolute(0),
                        None if target.absolute => Slot::Absolute(target.address),
                        None => Slot::Address(target.address),
                    };
                    let key = if object.symbols[index].binding() == STB_LOCAL {
                        format!("{k}:{index}").into_bytes()
                    } else {
                        name.clone()
                    };
                    // The image's own slot for the address serves as well.
                    let own = match value {
                        Slot::Address(address) => {
                            let held: &Vec<(u64, u64)> = held.get_or_init(|| slots_held(image, areas.room));
                            let first = held.partition_point(|&(held, _)| held < address);
                            held.get(first).filter(|&&(held, _)| held == address).map(|(_, slot)| slot)
                        }
                        Slot::Absolute(_) | Slot::Import(_) | Slot::ThreadImport(_) => None,
                    };
                    target.got = Some(match own {
                        Some(&slot) => slot,
                        None => slot_for(&mut slots, &key, areas, plan, value)?,
                    });
                }
            }
        }
        // The link's slots are those every object's accesses need: an
        // object whose accesses are other ones has a link in full make
        // other slots, or fewer.
        let none = || bald_elf_replace_tls::uses(Vec::new());
        let now = bald_elf_replace_tls::uses(thread_uses.clone());
        let was = old.tls_uses.unwrap_or_else(none);
        // An object may read more through the link's slots than it did,
        // and none fewer: what it read may be read by nothing else, and a
        // full link then has no such slot (`bald_elf_replace_tls::kept`).
        let kept = |read: &Vec<bald_elf_replace_tls::Used>| {
            let made = thread_slots.get_or_init(|| bald_elf_replace_tls::slots(image, &linked));
            let named = named.get_or_init(|| made.named.iter().map(|name| identity(name)).collect());
            bald_elf_replace_tls::kept(read, &thread_uses, plan.template.map(|_| named))
        };
        if options.shared.is_some() && was != now && !old.tls_read.as_ref().is_some_and(kept) {
            return Err("an edit changes which thread-locals a shared library's code reads through the loader".into());
        }
        plan.thread_uses.push((if options.shared.is_some() { now } else { was }, thread_uses));
        calls.sort_unstable();
        calls.dedup();
        if call_metadata && old.gnu_calls != calls {
            plan.gnu_calls_changed = true;
            call_deltas
                .extend(old.gnu_calls.iter().filter(|key| calls.binary_search(key).is_err()).map(|&key| (key, -1)));
            call_deltas
                .extend(calls.iter().filter(|key| old.gnu_calls.binary_search(key).is_err()).map(|&key| (key, 1)));
        }
        plan.gnu_calls.push(calls);
        plan.objects[k].targets = targets;
        plan.owned.push((plan.stubs.len(), plan.slots.len()));
    }
    let (deltas, turned) = options.hidden_call_targets.changes(&call_deltas)?;
    // A first call to a hidden name makes a GNU link write it local: the
    // patch does so for one a changed object defines, whose entry it
    // writes anew. One an unchanged object defines keeps the entry it has.
    for &(_, _, first) in &deltas {
        let Some(name) = first.and_then(|first| called.get(&first)) else { continue };
        if !plan.defined.iter().any(|defined| defined.contains_key(name)) {
            return Err("a first call to a hidden GNU PIE target needs a full link".into());
        }
        plan.gnu_called.push((name.clone(), true));
    }
    // So for a target whose callers come from none, and back to global
    // and hidden for one whose callers go: whoever defines it.
    if !turned.is_empty() {
        let mut named: FxHashMap<(u32, u64, u64), Vec<u8>> = FxHashMap::default();
        if turned.iter().any(|(source, _)| !called.contains_key(source)) {
            let wanted: FxHashSet<(u32, u64, u64)> = turned.iter().map(|&(source, _)| source).collect();
            let table = image.symtab.ok_or("the image has no symbol table")?;
            for symbol in image.symbols().ok_or("the image's symbols are malformed")? {
                let name = image.elf.symbol_name(table, *symbol).unwrap_or_default();
                if symbol.in_section() && wanted.contains(&identity(name)) {
                    named.entry(identity(name)).or_insert_with(|| name.to_vec());
                }
            }
        }
        for (source, now) in turned {
            let name = called.get(&source).or_else(|| named.get(&source));
            let name = name.ok_or("changed calls to a hidden GNU PIE target need a full link")?;
            plan.gnu_called.push((name.clone(), now));
        }
    }
    plan.gnu_call_deltas = deltas;
    if options.shared.is_some() && plan.template.is_some() {
        plan.thread_own = refills.done(thread_slots.get_or_init(|| bald_elf_replace_tls::slots(image, &linked)));
    }
    Ok(())
}
/// The thread-locals among the objects' names that the image defines and
/// exports: each one's dynamic symbol, and the slot the image reads its
/// offset from, if it has one.
fn exported_thread_locals(
    image: &Image<'_>,
    objects: &[(&Object<'_>, &Old)],
    machine: Machine,
) -> FxHashMap<Vec<u8>, (u32, Option<u64>)> {
    let mut found = FxHashMap::default();
    let Some(symbols) = image.dynsym.and_then(|table| Some((table, image.elf.symbols(table)?))) else {
        return found;
    };
    // The names the objects reach thread-locally: an export of one of
    // them is a thread-local now, whatever it was in the image.
    let mut named: rustc_hash::FxHashSet<&[u8]> = rustc_hash::FxHashSet::default();
    for (object, _) in objects {
        for i in 0..object.elf.sections.len() {
            for rela in object.relocations_of(i) {
                if machine.initial_exec(rela.kind) || machine.general_dynamic(rela.kind) {
                    named.insert(object.symbol_name(rela.sym as usize));
                }
            }
        }
    }
    let mut by_index = FxHashMap::default();
    for (index, symbol) in symbols.1.iter().enumerate().filter(|_| !named.is_empty()) {
        if symbol.shndx != u32::from(SHN_UNDEF) {
            let name = image.elf.symbol_name(symbols.0, *symbol).unwrap_or_default();
            if named.contains(name) {
                by_index.insert(index as u32, name.to_vec());
                found.insert(name.to_vec(), (index as u32, None));
            }
        }
    }
    for rela in image.dynamic_relocations().iter().filter(|r| r.kind == machine.kinds().thread_offset) {
        if let Some(entry) = by_index.get(&rela.sym).and_then(|name| found.get_mut(name)) {
            entry.1 = Some(rela.offset);
        }
    }
    found
}
/// The slots of the full link's global offset table that hold an address
/// of the image's own, by that address: `.got` up to the room a patch adds
/// its slots in (`room`, if the link left any). No patch writes them
/// again, and the loader makes of each the address it would make of
/// another slot for the same symbol. A debug build of Rust loads through
/// 740,000 of them, and a patch of 42 objects added 32,000 slots for
/// addresses the table already held: the room for them lasted one patch.
fn slots_held(image: &Image<'_>, room: u64) -> Vec<(u64, u64)> {
    let Some(table) = image.elf.find(b".got").map(|i| image.elf.sections[i]) else {
        return Vec::new();
    };
    let end = if room == 0 { table.addr + table.size } else { room.min(table.addr + table.size) };
    let within = |at: u64| table.addr <= at && at < end;
    let relocated = image.dynamic_relocations().iter().filter(|rela| within(rela.offset));
    if image.elf.header.kind == bald_elf_types::ET_DYN {
        let relative = image.machine.unwrap_or(bald_elf_replace_arch::Machine::X86_64).kinds().relative;
        // Those a link packs are in a table of their own, with each value in its slot.
        let packed = bald_elf_replace_relr::relatives(image, relative);
        let addressed = relocated.chain(packed.iter().filter(|rela| within(rela.offset)));
        let addressed = addressed.filter(|rela| rela.kind == relative && rela.sym == 0);
        // In the order of the addresses, to look one up in: three quarters
        // of a million, which a table of them took 14 ms to be made of.
        let mut held: Vec<(u64, u64)> = addressed.map(|rela| (rela.addend as u64, rela.offset)).collect();
        held.par_sort_unstable();
        return held;
    }
    // Where nothing is relocated at load, a slot holds its address already.
    let filled: FxHashSet<u64> = relocated.map(|rela| rela.offset).collect();
    let bytes = table.bytes(image.elf.data).unwrap_or_default();
    let slot = |(i, word): (usize, &[u8; 8])| (u64::from_le_bytes(*word), table.addr + 8 * i as u64);
    let held = bytes.as_chunks::<8>().0.iter().enumerate().map(slot);
    let mut held: Vec<(u64, u64)> =
        held.filter(|&(address, at)| address != 0 && within(at) && !filled.contains(&at)).collect();
    held.par_sort_unstable();
    held
}

fn slot_for(
    slots: &mut FxHashMap<Vec<u8>, u64>,
    key: &[u8],
    areas: &mut Areas,
    plan: &mut Plan,
    value: Slot,
) -> Result<u64, String> {
    if let Some(&slot) = slots.get(key) {
        return Ok(slot);
    }
    // A slot of the global offset table is read-only once the loader has
    // filled it, where the link left room that is.
    let area = if areas.relro.end != 0 { &mut areas.relro } else { &mut areas.data };
    let at = area.take(8, 8)?;
    plan.slots.push((at, value));
    slots.insert(key.to_vec(), at);
    Ok(at)
}
/// What the changed objects define, each name's first, and the image's imports.
type Named<'a> = (&'a FxHashMap<Vec<u8>, bald_elf_replace_plan::Pinned>, &'a FxHashMap<Vec<u8>, Import>);
fn symbol_target(
    k: usize,
    index: usize,
    objects: &[(&Object<'_>, &Old)],
    plan: &Plan,
    image_globals: &FxHashMap<Vec<u8>, Symbol>,
    (defined_first, imports): Named<'_>,
    escaped_data: &dyn Fn() -> bool,
) -> Result<Target, String> {
    let object = objects[k].0;
    let laid = &plan.objects[k];
    let symbol = *object.symbols.get(index).ok_or("a relocation names no symbol")?;
    let name = object.symbol_name(index);
    let defined = |address: u64, size: u64| Target {
        address,
        size,
        relaxable: symbol.kind() != STT_GNU_IFUNC,
        gnu_hidden: matches!(symbol.visibility(), 1 | 2),
        ..Target::default()
    };
    if symbol.shndx == u32::from(SHN_ABS) {
        return Ok(Target { absolute: true, ..defined(symbol.value, symbol.size) });
    }
    if symbol.shndx == u32::from(SHN_COMMON) {
        return Err("a changed object has common symbols".into());
    }
    if symbol.kind() == STT_GNU_IFUNC {
        return Err("a changed object uses an indirect function".into());
    }
    if symbol.binding() == STB_LOCAL || symbol.kind() == STT_SECTION {
        let section = symbol.shndx as usize;
        let address = laid.address.get(section).copied().flatten().ok_or_else(|| {
            format!("a live reference to {} is to a section the patch drops", String::from_utf8_lossy(name))
        })?;
        return Ok(defined(address + symbol.value, symbol.size));
    }
    // A shared library's export is whatever the loader binds the name to:
    // its own definition's address serves only what describes the
    // definition itself.
    if let Some(import) = plan.preemptible.get(name) {
        let own = defined_first.get(name).map(|pinned| pinned.address);
        return Ok(Target {
            address: own.unwrap_or(import.address),
            got: import.got.or(import.plt_got),
            import: Some(import.index),
            ..Target::default()
        });
    }
    // A global: the changed objects' own definitions first, then the image's.
    if let Some(pinned) = defined_first.get(name) {
        return Ok(Target {
            gnu_hidden: matches!(pinned.visibility, Some(1 | 2))
                || image_globals.get(name).is_some_and(|symbol| matches!(symbol.visibility(), 1 | 2)),
            gnu_localized: image_globals.get(name).is_some_and(|symbol| symbol.binding() == STB_LOCAL),
            ..defined(pinned.address, pinned.size)
        });
    }
    if let Some(global) = image_globals.get(name) {
        if bounds::data_bound(name) && escaped_data() {
            return Err(format!(
                "{} cannot describe re-placed data outside the original data/BSS ranges",
                String::from_utf8_lossy(name)
            ));
        }
        if global.kind() == STT_GNU_IFUNC {
            return Err("an image indirect function needs a full link".into());
        }
        return Ok(Target {
            absolute: global.shndx == u32::from(SHN_ABS),
            gnu_hidden: matches!(global.visibility(), 1 | 2),
            gnu_localized: global.binding() == STB_LOCAL,
            ..defined(global.value, global.size)
        });
    }
    if let Some(import) = imports.get(name) {
        return Ok(Target {
            address: import.address,
            got: import.got.or(import.plt_got),
            import: Some(import.index),
            ..Target::default()
        });
    }
    if symbol.binding() == STB_WEAK
        && symbol.shndx == u32::from(SHN_UNDEF)
        && !bald_elf_reserved_symbols::is_linker_defined(name)
        && name != b"__GNU_EH_FRAME_HDR"
        && !name.starts_with(b"__start_")
        && !name.starts_with(b"__stop_")
    {
        return Ok(Target { weak_undefined: true, ..Target::default() });
    }
    Err(format!("{} would need a new definition or import", String::from_utf8_lossy(name)))
}
