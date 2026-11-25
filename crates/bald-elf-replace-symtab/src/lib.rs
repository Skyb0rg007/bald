//! `.symtab` after a re-placing patch: the changed objects' old entries
//! replaced by their current ones, locals before globals.

use bald_elf_replace_elf::{STV_DEFAULT, Symbol, string};
use bald_elf_replace_headers::{self as headers, Symbols};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Plan, replaced};
use bald_elf_replace_state::State;
use bald_elf_types::{STB_LOCAL, STT_FILE, STT_SECTION, STT_TLS};
use rayon::prelude::{ParallelIterator as _, ParallelSlice as _};

/// What a patch changes in how the image binds names beyond its objects'
/// own definitions, which `.symtab` shows as a full link does.
pub struct Bindings<'a> {
    pub hidden: Hidden,
    /// Hidden names whose callers the patch has come from none (`true`):
    /// a GNU link writes them local, with their visibility cleared as it
    /// writes a local's; or to none, global and hidden again.
    pub called: &'a [(Vec<u8>, bool)],
    /// Hidden names a dynamic list asks for, which GNU links make local.
    pub localized: &'a rustc_hash::FxHashSet<Vec<u8>>,
    /// Names a version script makes local, whatever their visibility.
    pub scripted: &'a rustc_hash::FxHashSet<Vec<u8>>,
    pub imports: &'a [bald_elf_replace_dynsym::imports::NewImport],
    pub unimported: &'a [Vec<u8>],
}

/// How the image's link writes a hidden global definition in `.symtab`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Hidden {
    /// Global, as GNU links leave it.
    #[default]
    Global,
    /// Local and still hidden, as LLD writes it.
    Local,
    /// Local with its visibility cleared, as GNU links that export
    /// dynamically write it.
    LocalDefault,
}

pub fn rewrite(
    image: &Image<'_>,
    state: &State,
    objects: &[(&Object<'_>, &Old)],
    plan: &Plan,
    bindings: &Bindings<'_>,
) -> Result<Symbols, String> {
    let table = image.symtab.ok_or("the image has no symbol table")?;
    let section = image.elf.sections[table];
    let old = image.symbols().ok_or("the image's symbols are malformed")?;
    let strings = image
        .elf
        .bytes(usize::try_from(section.link).map_err(|_| "bad .strtab")?)
        .ok_or("the image's .strtab is malformed")?;
    // The image's names stay where they are, in memory and (while the
    // table has room) in the file: a debug image has 187 MB of them, and
    // each patch copied them twice. Only the changed objects' are added.
    let mut added: Vec<u8> = Vec::new();
    let first_global = usize::try_from(section.info).map_err(|_| "bad .symtab")?;
    let replaced_spans = replaced(objects, false);
    let in_old = |address: u64| replaced_spans.contains(address);
    // What other sections were folded into stays where it is, and is no
    // range of its object's. An unchanged object laid out again names it
    // there once more, and the name it had would be a second: that one
    // goes. (Not the name of a changed object's, which the patch lays out
    // elsewhere or not at all: its entry there is the only one.)
    let mut again: rustc_hash::FxHashSet<(&[u8], u64)> = rustc_hash::FxHashSet::default();
    for (k, (object, old)) in objects.iter().enumerate().filter(|(_, (_, old))| !old.held.is_empty()) {
        let laid = &plan.objects[k];
        let held = |at: u64| old.held.iter().any(|&(start, size)| start <= at && at - start < size.max(1));
        for (i, symbol) in object.symbols.iter().enumerate().filter(|(_, symbol)| symbol.in_section()) {
            let section = symbol.shndx as usize;
            let base = laid.address.get(section).copied().flatten().filter(|_| laid.live[section]);
            if let Some(at) = base.map(|base| base + symbol.value).filter(|&at| held(at)) {
                again.insert((object.symbol_name(i), at));
            }
        }
    }
    let globals: rustc_hash::FxHashSet<&[u8]> =
        objects.iter().flat_map(|(_, old)| old.globals.keys().map(Vec::as_slice)).collect();
    let locals: rustc_hash::FxHashSet<&[u8]> =
        objects.iter().flat_map(|(_, old)| old.locals.iter().map(Vec::as_slice)).collect();
    // A definition at an address folding made other sections' too: its
    // entry there goes when the patch lays it out elsewhere, or drops it.
    let shared: rustc_hash::FxHashMap<&[u8], u64> = (objects.iter())
        .flat_map(|(_, old)| old.globals.iter().filter(|(_, pin)| pin.shared))
        .map(|(name, pin)| (name.as_slice(), pin.address))
        .collect();
    let left = |symbol: &Symbol| {
        let name = string(strings, symbol.name).unwrap_or_default();
        shared.get(name) == Some(&symbol.value)
            && !plan.defined.iter().any(|names| names.get(name).is_some_and(|now| now.address == symbol.value))
    };
    let replaced = |symbol: &Symbol| {
        symbol.in_section()
            && !matches!(symbol.kind(), STT_FILE | STT_SECTION)
            && if !shared.is_empty() && symbol.kind() != STT_TLS && left(symbol) {
                true
            } else if symbol.kind() == STT_TLS && plan.template.is_some() {
                // Every object with thread-local data is laid out again.
                true
            } else if symbol.kind() == STT_TLS {
                let address = image.addressed(*symbol).value;
                (image.tls.is_some_and(|tls| address < tls.initialized) && in_old(address))
                    || objects.iter().enumerate().any(|(k, (object, old))| {
                        old.present.is_none()
                            && object.symbols.iter().enumerate().any(|(i, new)| {
                                new.kind() == STT_TLS
                                    && new.in_section()
                                    && object.symbol_name(i) == string(strings, symbol.name).unwrap_or_default()
                                    && plan.objects[k]
                                        .address
                                        .get(new.shndx as usize)
                                        .copied()
                                        .flatten()
                                        .is_some_and(|base| base + new.value == address)
                            })
                    })
                    || objects.iter().any(|(_, old)| {
                        old.present.is_none()
                            && old.tls.iter().any(|&(at, size)| at <= address && address < at.saturating_add(size))
                    })
            } else {
                let name = string(strings, symbol.name).unwrap_or_default();
                (in_old(symbol.value) || again.contains(&(name, symbol.value))) && {
                    if symbol.binding() == STB_LOCAL {
                        // Full links localize hidden globals. Retire their old
                        // entries too, rather than append a second definition.
                        locals.contains(name) || globals.contains(name)
                    } else {
                        globals.contains(name)
                    }
                }
            }
    };
    // A global the image holds as a local stays one, with the visibility
    // the link wrote: its script made it local, or another object's view
    // of the name hides it. It is the local of that name in the ranges of
    // the object that defines it: at its pinned address, or where a patch
    // moved its body.
    let pins: rustc_hash::FxHashMap<&[u8], usize> = (objects.iter().enumerate())
        .flat_map(|(k, (_, old))| old.globals.keys().map(move |name| (name.as_slice(), k)))
        .collect();
    let owns = |k: usize, at: u64| {
        let old = objects[k].1;
        let ranges = old.ranges.iter().map(|&(start, size, _)| (start, size)).chain(old.tls.iter().copied());
        ranges.into_iter().any(|(start, size)| start <= at && at - start < size.max(1))
    };
    // And one the image holds global but hidden, where the link leaves
    // hidden names global, stays hidden though its own object's view of
    // it is default: another object's view hid it.
    let was_hidden: rustc_hash::FxHashMap<&[u8], u8> = (old.iter().skip(first_global))
        .filter(|symbol| symbol.in_section() && matches!(symbol.visibility(), 1 | 2))
        .filter_map(|symbol| Some((string(strings, symbol.name)?, symbol.visibility())))
        .filter(|(name, _)| pins.contains_key(name))
        .collect();
    let mut was_local: rustc_hash::FxHashMap<&[u8], u8> = rustc_hash::FxHashMap::default();
    for symbol in old.iter().take(first_global).filter(|symbol| symbol.in_section()) {
        let at = image.addressed(*symbol).value;
        if symbol.kind() != STT_TLS && !in_old(at) {
            continue;
        }
        let name = string(strings, symbol.name).unwrap_or_default();
        if pins.get(name).is_some_and(|&k| owns(k, at)) {
            was_local.insert(name, symbol.other);
        }
    }
    let section_of = headers::section_of(image, state);
    // Each of the image's symbols is kept, or goes, by itself: every core
    // reads its share of a table of a million.
    let keep = |symbol: &Symbol, global: bool| -> Result<Option<Symbol>, String> {
        if replaced(symbol) {
            return Ok(None);
        }
        // An import the patch takes out is named with its version here.
        if symbol.shndx == 0 && !bindings.unimported.is_empty() {
            let name = string(strings, symbol.name).unwrap_or_default();
            let name = name.split(|&byte| byte == b'@').next().unwrap_or_default();
            if bindings.unimported.iter().any(|goes| goes == name) {
                return Ok(None);
            }
        }
        let mut kept = *symbol;
        // A name another input gave data the patch moves (a script's or
        // `--defsym`'s alias) would be left behind.
        let left = |&(_, at, room): &(Vec<u8>, u64, u64)| at <= kept.value && kept.value - at < room;
        if global && kept.in_section() && kept.kind() != STT_TLS && plan.moved.iter().any(left) {
            let name = string(strings, symbol.name).unwrap_or_default();
            // So are the bounds a RISC-V link defines, and the address its
            // global pointer holds.
            let riscv = image.elf.header.machine == bald_elf_types::EM_RISCV
                && matches!(name, b"__DATA_BEGIN__" | b"__SDATA_BEGIN__" | b"__BSS_END__" | b"__global_pointer$");
            if !bald_elf_reserved_symbols::is_linker_defined(name) && !riscv {
                return Err(format!("{} names data that moves", String::from_utf8_lossy(name)));
            }
        }
        // A thread-local symbol's value is an offset in the template.
        if kept.in_section() && kept.kind() != STT_TLS {
            // Padding after an output section can legitimately own symbols.
            // Only changed ranges and rebuilt unwind data need a new owner.
            let same =
                !in_old(kept.value) && image.elf.section_name(kept.shndx as usize) != Some(b".eh_frame".as_slice());
            if !same {
                kept.shndx = section_of(kept.value);
            }
        }
        Ok(Some(kept))
    };
    let kept = |symbols: &[Symbol], global: bool| -> Result<Vec<Symbol>, String> {
        let share = |share: &[Symbol]| share.iter().filter_map(|symbol| keep(symbol, global).transpose()).collect();
        let shares: Vec<Result<Vec<Symbol>, String>> = symbols.par_chunks(1 << 13).map(share).collect();
        // With room for the changed objects' own: a table of a million
        // entries is not copied to add the first of them.
        let spare: usize = objects.iter().map(|(object, _)| object.symbols.len()).sum();
        let mut kept = Vec::with_capacity(symbols.len() + spare);
        for share in shares {
            kept.extend(share?);
        }
        Ok(kept)
    };
    let (were_local, were_global) = old.split_at(first_global.max(1).min(old.len()));
    let mut locals = kept(were_local.get(1..).unwrap_or_default(), false)?;
    let mut globals = kept(were_global, true)?;
    // An unchanged object's definition whose callers came from none, or
    // went: its one entry turns local, or global and hidden again.
    for (name, now) in bindings.called {
        let (from, to) = if *now { (&mut globals, &mut locals) } else { (&mut locals, &mut globals) };
        let named = |symbol: &Symbol| symbol.in_section() && string(strings, symbol.name) == Some(name.as_slice());
        let mut at = from.iter().enumerate().filter(|(_, symbol)| named(symbol)).map(|(i, _)| i);
        let Some(i) = at.next() else { continue };
        if at.next().is_some() {
            return Err(format!("{} has several entries to bind anew", String::from_utf8_lossy(name)));
        }
        let mut entry = from.remove(i);
        let binding = if *now { STB_LOCAL } else { bald_elf_types::STB_GLOBAL };
        entry.info = (binding << 4) | entry.kind();
        entry.other = if *now { entry.other & !3 } else { (entry.other & !3) | 2 };
        to.push(entry);
    }
    let mut defined = Vec::new();
    for (k, (object, _)) in objects.iter().enumerate() {
        let laid = &plan.objects[k];
        for (i, symbol) in object.symbols.iter().enumerate().skip(1) {
            if !symbol.in_section() || matches!(symbol.kind(), STT_FILE | STT_SECTION) {
                continue;
            }
            let name = object.symbol_name(i);
            let Some(base) = (laid.address.get(symbol.shndx as usize).copied().flatten())
                .filter(|_| laid.live[symbol.shndx as usize])
            else {
                continue;
            };
            if name.is_empty() || name.starts_with(b".L") {
                continue;
            }
            let local = symbol.binding() == STB_LOCAL;
            let value = if local {
                base + symbol.value
            } else {
                // A weak copy that lost names nothing: the winner's entry stays.
                let Some(pinned) = plan.defined[k].get(name) else {
                    continue;
                };
                pinned.address
            };
            let offset = u32::try_from(strings.len() + added.len()).map_err(|_| ".strtab is too large")?;
            added.extend_from_slice(name);
            added.push(0);
            let tls = symbol.kind() == STT_TLS;
            let (value, shndx) = if tls {
                let start =
                    plan.template.map(|t| t.start).or(image.tls.map(|t| t.start)).ok_or("missing TLS template")?;
                let kind = object.elf.sections[symbol.shndx as usize].kind;
                // A template laid out afresh has its two sections anew.
                let within = |s: &bald_elf_replace_elf::Section| {
                    plan.template.is_some() || (s.addr <= value && value <= s.addr.saturating_add(s.size))
                };
                let section = image
                    .elf
                    .sections
                    .iter()
                    .position(|s| s.flags & bald_elf_types::SHF_TLS != 0 && s.kind == kind && within(s))
                    .ok_or("TLS symbol has no output section")?;
                (value.wrapping_sub(start), section as u32)
            } else {
                (value, section_of(value))
            };
            let mut entry = Symbol { name: offset, value, shndx, ..*symbol };
            // A moved pinned function is named where its body is: what
            // runs there is the function, which a debugger stops in and a
            // profiler counts. The jump at its pinned address has no name.
            // The dynamic symbol table keeps the pinned address, which is
            // the function's identity for everything that refers to it.
            let exported = entry;
            if !tls && !local && value != base + symbol.value {
                entry.value = base + symbol.value;
                entry.shndx = section_of(entry.value);
            }
            // A hidden global as the image's link writes one. A protected
            // one stays global, and exported where the link exports.
            let form = match () {
                () if bindings.localized.contains(name) => Hidden::LocalDefault,
                () if bindings.called.iter().any(|(called, now)| *now && called.as_slice() == name) => {
                    Hidden::LocalDefault
                }
                () if bindings.called.iter().any(|(called, now)| !*now && called.as_slice() == name) => Hidden::Global,
                () => bindings.hidden,
            };
            let uncalled = bindings.called.iter().any(|(called, now)| !*now && called.as_slice() == name);
            let kept = was_local.get(name).copied().filter(|_| !local && !uncalled);
            if let Some(&hidden) = was_hidden.get(name).filter(|_| !local && symbol.visibility() == 0) {
                entry.other = (entry.other & !3) | hidden;
            }
            if kept.is_some() || (!local && bindings.scripted.contains(name)) {
                entry.info = (STB_LOCAL << 4) | symbol.kind();
                entry.other =
                    kept.unwrap_or(if bindings.hidden == Hidden::Local { entry.other } else { entry.other & !3 });
                locals.push(entry);
            } else if !local && matches!(entry.visibility(), 1 | 2) && form == Hidden::Global {
                globals.push(entry);
            } else if !local && matches!(symbol.visibility(), 1 | 2) {
                entry.info = (STB_LOCAL << 4) | symbol.kind();
                if form == Hidden::LocalDefault {
                    entry.other &= !3;
                }
                locals.push(entry);
            } else if local {
                // Match full-link local symbols: hidden output locals otherwise
                // look like localized globals to the next replacement proof.
                entry.other = STV_DEFAULT;
                locals.push(entry);
            } else {
                defined.push((name.to_vec(), exported));
                globals.push(entry);
            }
        }
    }
    // An import the patch adds, as a full link names it: with its version
    // in a GNU link, and plainly in LLD's.
    for import in bindings.imports {
        let offset = u32::try_from(strings.len() + added.len()).map_err(|_| ".strtab is too large")?;
        added.extend_from_slice(&import.name);
        if let Some(version) = import.version.as_ref().filter(|_| bindings.hidden != Hidden::Local) {
            added.push(b'@');
            added.extend_from_slice(version);
        }
        added.push(0);
        let binding = if import.weak { bald_elf_types::STB_WEAK } else { bald_elf_types::STB_GLOBAL };
        let kind = if import.kind == bald_elf_types::STT_GNU_IFUNC { bald_elf_types::STT_FUNC } else { import.kind };
        globals.push(Symbol { name: offset, info: (binding << 4) | kind, ..Symbol::default() });
    }
    let gnu = |symbol: &Symbol| symbol.binding() == bald_elf_types::STB_GNU_UNIQUE || symbol.kind() == 10;
    let gnu_abi = (bindings.hidden != Hidden::Local).then(|| locals.iter().chain(&globals).any(gnu));
    let first = u32::try_from(locals.len() + 1).map_err(|_| "too many symbols")?;
    let mut symtab = Vec::with_capacity((1 + locals.len() + globals.len()) * Symbol::default().encode().len());
    symtab.extend_from_slice(&Symbol::default().encode());
    for symbol in locals.iter().chain(&globals) {
        symtab.extend_from_slice(&symbol.encode());
    }
    let _ = string;
    let (names_kept, names_added) = (strings.len() as u64, added);
    Ok(Symbols { symtab, names_kept, names_added, first_global: first, defined, gnu_abi })
}
