//! What each symbol a changed object's live relocations use resolves to,
//! with the stubs and GOT slots imports and unrelaxable loads need.
mod bounds;
use bald_elf_replace_elf::Symbol;
use bald_elf_replace_image::{Image, Import};
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Areas, Old, Options, Plan, Slot};
use bald_elf_replace_reloc::{Context, Target, needs_got};
use bald_elf_types::{
    R_X86_64_GOTTPOFF, R_X86_64_PC32, R_X86_64_PLT32, SHF_EXECINSTR, SHN_ABS, SHN_COMMON, SHN_UNDEF, STB_LOCAL,
    STB_WEAK, STT_GNU_IFUNC, STT_SECTION,
};
use rustc_hash::FxHashMap;
pub fn resolve(
    image: &Image<'_>,
    objects: &[(&Object<'_>, &Old)],
    areas: &mut Areas,
    options: &Options,
    plan: &mut Plan,
) -> Result<(), String> {
    let (image_globals, mut imports) = (std::mem::take(&mut plan.globals), std::mem::take(&mut plan.imports));
    // A slot an earlier patch made for one of these objects goes with the
    // object's old layout: it is not one to read again.
    let gone = bald_elf_replace_plan::replaced(objects, false);
    for import in imports.values_mut().chain(plan.preemptible.values_mut()) {
        for slot in [&mut import.got, &mut import.plt_got, &mut import.thread_got] {
            *slot = slot.filter(|&at| !gone.contains(at));
        }
    }
    let (image_globals, imports) = (&image_globals, &imports);
    let context = Context {
        pie: options.pie,
        relax: options.relax,
        lld: options.lld,
        tls_end: plan.template.map(|t| t.end()).or(image.tls.map(|tls| tls.end)),
    };
    let escaped_data = std::cell::OnceCell::new();
    // A GNU link reads a thread-local its dynamic image exports through
    // a slot the loader fills, wherever the access allows one.
    let exported = if options.lld { FxHashMap::default() } else { exported_thread_locals(image, objects) };
    for (k, (object, _)) in objects.iter().enumerate() {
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
                let target = symbol_target(k, index, objects, plan, image_globals, imports, &|| {
                    *escaped_data.get_or_init(|| bounds::escaped(image, objects, plan))
                })?;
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
                let import = target.import.and_then(|_| imports.get(&name).or_else(|| plan.preemptible.get(&name)));
                let import = import.copied();
                let import = import.as_ref();
                if let Some(import) = import
                    && matches!(rela.kind, R_X86_64_PLT32 | R_X86_64_PC32)
                {
                    if rela.kind == R_X86_64_PC32
                        && (!executable
                            || !rela
                                .offset
                                .checked_sub(1)
                                .and_then(|at| bytes.get(at as usize))
                                .is_some_and(|opcode| matches!(*opcode, 0xe8 | 0xe9)))
                    {
                        return Err("a non-call PC-relative import reference needs a full link".into());
                    }
                    if let Some(address) = import.plt {
                        target.address = address;
                        continue;
                    }
                    let stub = match stubs.get(&name) {
                        Some(&stub) => stub,
                        None => {
                            let slot = match import.plt_got.or(import.got) {
                                Some(slot) => slot,
                                None => slot_for(&mut slots, &name, areas, plan, Slot::Import(import.index))?,
                            };
                            let at = areas.code.take(8, 8)?;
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
                    && rela.kind == bald_elf_types::R_X86_64_GOTTPOFF
                {
                    let key = [name.as_slice(), b"@tpoff"].concat();
                    target.got = Some(match import.thread_got {
                        Some(slot) => slot,
                        None => slot_for(&mut slots, &key, areas, plan, Slot::ThreadImport(import.index))?,
                    });
                    continue;
                }
                if import.is_none()
                    && object.symbols[index].binding() != STB_LOCAL
                    && matches!(rela.kind, R_X86_64_GOTTPOFF | bald_elf_types::R_X86_64_TLSGD)
                {
                    let added = options.exports.as_ref().is_some_and(|added| added.contains(&name));
                    let known = exported.get(&name).copied();
                    if (added || known.is_some()) && rela.kind != R_X86_64_GOTTPOFF {
                        return Err("a general-dynamic access to an exported thread-local needs a full link".into());
                    }
                    if added && known.is_none() {
                        return Err("a new exported thread-local read through the GOT needs a full link".into());
                    }
                    if let Some((sym, slot)) = known {
                        let key = [name.as_slice(), b"@tpoff"].concat();
                        target.got = Some(match slot {
                            Some(slot) if !gone.contains(slot) => {
                                plan.thread_slots.insert(slot);
                                slot
                            }
                            _ => slot_for(&mut slots, &key, areas, plan, Slot::ThreadImport(sym))?,
                        });
                        continue;
                    }
                }
                if target.got.is_none()
                    && needs_got(rela.kind, bytes, rela.offset, rela.addend, target, executable, &context)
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
                    target.got = Some(slot_for(&mut slots, &key, areas, plan, value)?);
                }
            }
        }
        plan.objects[k].targets = targets;
        plan.owned.push((plan.stubs.len(), plan.slots.len()));
    }
    Ok(())
}
/// The thread-locals among the objects' names that the image defines and
/// exports: each one's dynamic symbol, and the slot the image reads its
/// offset from, if it has one.
fn exported_thread_locals(
    image: &Image<'_>,
    objects: &[(&Object<'_>, &Old)],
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
                if matches!(rela.kind, R_X86_64_GOTTPOFF | bald_elf_types::R_X86_64_TLSGD) {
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
    for rela in image.dynamic_relocations().iter().filter(|r| r.kind == bald_elf_types::R_X86_64_TPOFF64) {
        if let Some(entry) = by_index.get(&rela.sym).and_then(|name| found.get_mut(name)) {
            entry.1 = Some(rela.offset);
        }
    }
    found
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
    let at = areas.data.take(8, 8)?;
    plan.slots.push((at, value));
    slots.insert(key.to_vec(), at);
    Ok(at)
}
fn symbol_target(
    k: usize,
    index: usize,
    objects: &[(&Object<'_>, &Old)],
    plan: &Plan,
    image_globals: &FxHashMap<Vec<u8>, Symbol>,
    imports: &FxHashMap<Vec<u8>, Import>,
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
        let own = plan.defined.iter().find_map(|defined_by| defined_by.get(name)).map(|pinned| pinned.address);
        return Ok(Target {
            address: own.unwrap_or(import.address),
            got: import.got.or(import.plt_got),
            import: Some(import.index),
            ..Target::default()
        });
    }
    // A global: the changed objects' own definitions first, then the image's.
    for defined_by in &plan.defined {
        if let Some(pinned) = defined_by.get(name) {
            return Ok(defined(pinned.address, pinned.size));
        }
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
        return Ok(Target { absolute: global.shndx == u32::from(SHN_ABS), ..defined(global.value, global.size) });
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
