//! Re-place changed ELF objects in added image segments.
mod apply;
use bald_elf_replace_headers as headers;
mod tables;
use bald_elf_replace_arch::Machine;
use bald_elf_replace_elf::Writes;
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Areas, Cursor, Old};
use bald_elf_replace_state::{Area, State};
pub struct Changed<'a> {
    pub key: String,
    pub hash: u64,
    pub object: Object<'a>,
    pub old: Old,
}
pub struct Options<'a> {
    pub name_keys: &'a bald_input_name::NameHashKeys,
    pub hidden_call_targets: &'a bald_elf_replace_state::calls::Proof,
    pub gc: bool,
    pub relax: bool,
    pub lld: bool,
    pub dead_reloc: &'a [(String, u64)],
    pub unused: rustc_hash::FxHashSet<Vec<u8>>,
    /// The names the changed objects newly define that the link exports,
    /// when the patch may change what the image exports.
    pub exports: Option<rustc_hash::FxHashSet<Vec<u8>>>,
    /// The names the changed objects newly use that a shared library of
    /// the link defines.
    pub imports: Vec<bald_elf_replace_dynsym::imports::NewImport>,
    /// Imports an earlier patch added that nothing uses any more.
    pub unimported: Vec<Vec<u8>>,
    /// How the image's link writes a hidden global definition, and the
    /// hidden names its dynamic list makes local.
    pub hidden: bald_elf_replace_symtab::Hidden,
    pub localized: rustc_hash::FxHashSet<Vec<u8>>,
    /// The names the changed objects define that the link's version script
    /// makes local.
    pub scripted: rustc_hash::FxHashSet<Vec<u8>>,
    /// The data names the patch may move: every object that names one is
    /// among the changed ones.
    pub movable: &'a rustc_hash::FxHashSet<Vec<u8>>,
    /// The room the full link left: what the loader protects after
    /// relocation, and after the unwind records.
    pub room: bald_elf_replace_room::Room,
    /// The link neither sorts nor shuffles an object's sections.
    pub several: bool,
    pub shared: bool,
    /// Set to lay the thread-local template out afresh: the place in the
    /// link's order of each object that has thread-local data, by its key.
    pub template: Option<&'a rustc_hash::FxHashMap<String, u64>>,
    /// Set where the image's link exports what live code loads through the
    /// GOT, as GNU's RISC-V links do: whether the image's export of a
    /// name stands whatever the changed objects load now.
    pub export_stands: Option<Stands<'a>>,
    /// Set for a link that collects unused sections, which imports a name
    /// only for a section it keeps: asked, of the patch as planned, whether
    /// its imports are those of the sections such a link would keep.
    pub kept: Option<Kept<'a>>,
}
pub type Kept<'a> = &'a dyn Fn(&[(&Object<'_>, &Old)], &bald_elf_replace_plan::Plan) -> Result<(), Refused>;
/// Whether the image's export of a name stands without the changed objects.
pub type Stands<'a> = &'a dyn Fn(&[u8]) -> Result<bool, String>;
/// Why a patch was not made.
pub enum Refused {
    /// The link must run in full.
    Reason(String),
    /// Data with these names must move, and the objects that name them
    /// are not all laid out again.
    Moves(Vec<Vec<u8>>),
    /// A changed object's thread-local data has another shape: the
    /// template is laid out afresh with every object that has or reads
    /// thread-local data, which are not all among the changed ones.
    Template,
    /// The caller asks for other imports: the patch is planned again.
    Retry,
}
impl From<String> for Refused {
    fn from(reason: String) -> Self {
        Refused::Reason(reason)
    }
}
impl From<&str> for Refused {
    fn from(reason: &str) -> Self {
        Refused::Reason(reason.into())
    }
}
pub struct Patched {
    pub writes: Writes,
    pub gnu_call_deltas: Vec<(u32, i32, Option<bald_elf_replace_state::calls::Identity>)>,
    pub gnu_calls_changed: bool,
    pub length: u64,
    pub build_id: Option<(u64, usize)>,
    pub state: State,
    pub unexported: Vec<Vec<u8>>,
}
fn cursor(area: Area) -> Cursor {
    Cursor { next: area.vaddr + area.used, end: area.end() }
}
/// Donated slots can overlap the donor's or receiver's section records.
/// Only that rare history needs an unchanged-owner range proof; ordinary
/// patches neither collect nor sort the prior objects' storage.
fn ownership(state: &State, changed: &[Changed<'_>]) -> Result<(), String> {
    if !state.shared_ownership {
        return Ok(());
    }
    let keys: rustc_hash::FxHashSet<&str> = changed.iter().map(|c| c.key.as_str()).collect();
    let mut kept: Vec<(u64, u64)> = state
        .objects
        .iter()
        .filter(|object| !keys.contains(object.key.as_str()))
        .flat_map(|object| object.ranges.iter())
        .filter(|&&(_, size, _)| size != 0)
        .map(|&(start, size, _)| (start, start.saturating_add(size)))
        .collect();
    kept.sort_unstable();
    let mut end = 0;
    for range in &mut kept {
        end = end.max(range.1);
        range.1 = end;
    }
    for range in changed.iter().flat_map(|c| c.old.replaced()).filter(|&&(_, size, _)| size != 0) {
        let &(start, size, _) = range;
        let after = kept.partition_point(|&(at, _)| at < start.saturating_add(size));
        if after != 0 && kept[after - 1].1 > start {
            return Err("a changed range overlaps storage owned by another object after a donation".into());
        }
    }
    Ok(())
}
/// Cached placements cannot prove which observable GC table records
/// died: an image with a table a program walks, or one ordered by other
/// sections, is not re-placed where the link collects sections.
pub fn collectable(image: &Image<'_>, gc: bool) -> Result<(), String> {
    let table = |(i, section): (usize, &bald_elf_replace_elf::Section)| {
        let name = image.elf.section_name(i).unwrap_or_default();
        section.flags & bald_elf_types::SHF_LINK_ORDER != 0
            || (section.flags & bald_elf_types::SHF_ALLOC != 0
                && !name.is_empty()
                && (name[0].is_ascii_alphabetic() || name[0] == b'_')
                && name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_'))
    };
    // A table's member is live by what refers to it, and an edit may take
    // the last reference away: the link's record of what kept each says
    // whether this one can.
    let known =
        |section: &bald_elf_replace_elf::Section| image.kept.as_ref().is_some_and(|kept| kept.covers(section.addr));
    if gc && image.elf.sections.iter().enumerate().any(|(i, section)| table((i, section)) && !known(section)) {
        return Err("GC table membership requires a full liveness pass".into());
    }
    Ok(())
}
/// What a patch does not write of an AArch64 link: memory tagging's table
/// of globals, a procedure call standard the loader must be told of, and
/// procedure linkage entries that authenticate the pointers they load.
fn aarch64(image: &Image<'_>, changed: &[Changed<'_>]) -> Result<(), String> {
    // DT_AARCH64_MEMTAG_MODE to DT_AARCH64_MEMTAG_GLOBALSSZ
    const MEMTAG: std::ops::RangeInclusive<u64> = 0x7000_0009..=0x7000_000f;
    // STO_AARCH64_VARIANT_PCS
    const VARIANT_PCS: u8 = 0x80;
    const DT_AARCH64_PAC_PLT: u64 = 0x7000_0003;
    if image.dynamic.as_ref().is_some_and(|dynamic| dynamic.get(DT_AARCH64_PAC_PLT).is_some()) {
        return Err("an image with authenticated procedure linkage entries is not re-placed".into());
    }
    if image
        .dynamic
        .as_ref()
        .is_some_and(|dynamic| dynamic.entries.iter().any(|(_, entry)| MEMTAG.contains(&entry.tag)))
    {
        return Err("an image with tagged globals is not re-placed".into());
    }
    if changed.iter().any(|c| c.object.symbols.iter().any(|symbol| symbol.other & VARIANT_PCS != 0)) {
        return Err("a symbol of a variant procedure call standard needs a full link".into());
    }
    Ok(())
}
pub fn patch(
    image: &Image<'_>,
    state: Option<State>,
    changed: &[Changed<'_>],
    options: &Options<'_>,
    generation: [u8; 16],
) -> Result<Patched, Refused> {
    let data = image.elf.data;
    let machine = image.machine.ok_or("only x86-64, AArch64 and RISC-V images are re-placed")?;
    if changed.iter().any(|c| !c.object.of_machine(image.elf.header.machine)) {
        return Err("a changed object is of another machine than the image".into());
    }
    if machine == Machine::Aarch64 {
        aarch64(image, changed)?;
    }
    if image.symtab.is_none() {
        return Err("the image has no symbol table".into());
    }
    bald_elf_replace_valid::valid(image, changed.iter().map(|c| (c.key.as_str(), c.object.elf.data)), options.lld)?;
    collectable(image, options.gc)?;
    let first = state.is_none();
    if first && image.spare_segments().len() < 3 {
        return Err("the image has no spare program headers".into());
    }
    let mut state =
        state.unwrap_or_else(|| bald_elf_replace_first::first(image, generation, data.len() as u64, options.room));
    ownership(&state, changed)?;
    let rodata_end = bald_elf_replace_dynsym::rodata_limit(&state)?;
    let mut rodata = cursor(state.rodata);
    rodata.end = rodata_end;
    let (relro, room) = (cursor(state.relro), state.relro.vaddr);
    let mut areas = Areas { code: cursor(state.code), rodata, data: cursor(state.data), relro, room };
    let objects: Vec<_> = changed.iter().map(|c| (&c.object, &c.old)).collect();
    if machine == Machine::Riscv64 {
        bald_elf_replace_riscv::check(image, &objects)?;
    }
    let dead_reloc = options.dead_reloc;
    let exports = options.exports.as_ref();
    let imports = &options.imports;
    let options_unimported = options.unimported.clone();
    let (hidden_form, localized, movable) = (options.hidden, options.localized.clone(), options.movable);
    let scripted = options.scripted.clone();
    let (options_stands, kept) = (options.export_stands, options.kept);
    let provisional = bald_elf_replace_dynsym::imports::provisional(image);
    let numbered = |(n, import): (usize, &bald_elf_replace_dynsym::imports::NewImport)| {
        let index = provisional + n as u32;
        (import.name.clone(), bald_elf_replace_image::Import { index, weak: import.weak, ..Default::default() })
    };
    // A shared library's new exports are numbered after the new imports,
    // in the order of their names, until the table is rebuilt.
    // A name some object sees protected binds directly, as a hidden one.
    let guarded: rustc_hash::FxHashSet<&[u8]> = (changed.iter())
        .flat_map(|c| (0..c.object.symbols.len()).map(move |i| (&c.object, i)))
        .filter(|(object, i)| object.symbols[*i].binding() != 0 && object.symbols[*i].visibility() != 0)
        .map(|(object, i)| object.symbol_name(i))
        .collect();
    let mut added: Vec<&Vec<u8>> =
        exports.into_iter().flatten().filter(|name| !guarded.contains(name.as_slice())).collect();
    added.sort_unstable();
    let added: Vec<Vec<u8>> = added.into_iter().cloned().collect();
    let past = provisional + imports.len() as u32;
    let export = |(n, name): (usize, &Vec<u8>)| {
        (name.clone(), bald_elf_replace_image::Import { index: past + n as u32, ..Default::default() })
    };
    let shared = options.shared.then(|| added.iter().enumerate().map(export).collect());
    let fixed_local = localized.union(&scripted).cloned().collect();
    let options = bald_elf_replace_plan::Options {
        fixed_local: &fixed_local,
        call_all_fixed: hidden_form != bald_elf_replace_symtab::Hidden::Global,
        name_keys: options.name_keys,
        hidden_call_targets: options.hidden_call_targets,
        shared,
        imports: imports.iter().enumerate().map(numbered).collect(),
        exports: exports.cloned(),
        several: options.several,
        gc: options.gc,
        pie: image.pie,
        relax: options.relax,
        lld: options.lld,
        unused: options.unused.clone(),
        unfold: movable.clone(),
        template: options.template.map(|order| changed.iter().map(|c| order.get(&c.key).copied()).collect()),
    };
    let mut plan = bald_elf_replace_plan::plan(image, &objects, &mut areas, &options)?;
    if plan.retemplate {
        return Err(Refused::Template);
    }
    // Data that moves is the caller's to answer for before anything else
    // is asked of this layout: it lays out what names the data and plans
    // again, or finds that too much to patch. Resolving the names and
    // settling what is kept first took as long as the plan, for nothing.
    let moves = |plan: &bald_elf_replace_plan::Plan| -> Vec<Vec<u8>> {
        plan.moved.iter().map(|(name, ..)| name).filter(|name| !movable.contains(*name)).cloned().collect()
    };
    if let moves @ [_, ..] = moves(&plan).as_slice() {
        return Err(Refused::Moves(moves.to_vec()));
    }
    bald_elf_replace_resolve::resolve(image, &objects, &mut areas, &options, &mut plan)?;
    kept.map_or(Ok(()), |kept| kept(&objects, &plan))?;
    let loads = options_stands.map(|stands| bald_elf_replace_riscv::exports(image, &objects, &plan, stands));
    let loads = loads.transpose()?.unwrap_or_default();
    // An AArch64 link says of its procedure linkage table, in dynamic
    // tags, how its entries are protected: with the table's first entry
    // a full link writes them.
    let linkage = |dynamic: &bald_elf_replace_image::Dynamic| dynamic.get(bald_elf_types::DT_JMPREL as u64).is_some();
    if machine == Machine::Aarch64 && !plan.stubs.is_empty() && image.dynamic.as_ref().is_some_and(|d| !linkage(d)) {
        return Err("a first procedure linkage entry needs a full link's dynamic tags".into());
    }
    let moves = moves(&plan);
    if !moves.is_empty() {
        return Err(Refused::Moves(moves));
    }
    state.shared_ownership |= plan.shared_ownership;
    let mut writes = Writes::default();
    let applied = apply::apply(image, &state, &objects, &plan, &areas, &options, &mut writes)?;
    // A definition that is no longer what its folded address holds moves:
    // the caller lays out what names it, and asks again.
    if !applied.unfolded.is_empty() {
        let names = applied.unfolded.iter().flat_map(|&(k, section)| {
            let object = objects[k].0;
            let defined = move |(i, symbol): (usize, &bald_elf_replace_elf::Symbol)| {
                (symbol.binding() != 0 && symbol.shndx as usize == section).then(|| object.symbol_name(i).to_vec())
            };
            object.symbols.iter().enumerate().filter_map(defined)
        });
        return Err(Refused::Moves(names.collect()));
    }
    // What stays folded is not laid out: the image has it.
    for laid in &mut plan.objects {
        for &section in &laid.verify {
            laid.live[section] = false;
        }
    }
    state.code.used = areas.code.next - state.code.vaddr;
    state.rodata.used = areas.rodata.next - state.rodata.vaddr;
    state.data.used = areas.data.next - state.data.vaddr;
    state.relro.used = areas.relro.next - state.relro.vaddr;
    let bindings = bald_elf_replace_symtab::Bindings {
        hidden: hidden_form,
        called: &plan.gnu_called,
        localized: &localized,
        scripted: &scripted,
        imports,
        unimported: &options_unimported,
    };
    let symbols = bald_elf_replace_symtab::rewrite(image, &state, &objects, &plan, &bindings)?;
    let old_globals = objects.iter().flat_map(|(_, old)| old.globals.keys().map(Vec::as_slice));
    let retired = old_globals.chain(loads.unexported.iter().map(Vec::as_slice)).collect();
    let (defined, newly) = loads.widen(&symbols.defined, exports)?;
    let exported = bald_elf_replace_dynsym::rewrite(
        image,
        &mut state,
        &bald_elf_replace_dynsym::Exports {
            retired,
            defined: &defined,
            added: newly.as_deref(),
            unused: &options.unused,
            unexported: &loads.unexported,
            lld: options.lld,
            numbered: if options.shared.is_some() { &added } else { &[] },
        },
        (imports, &options_unimported),
        &mut writes,
    )?;
    let tables = tables::rewrite(image, &mut state, first, &objects, &plan, &applied, exported.as_ref(), &mut writes)?;
    let debug = bald_elf_replace_debug::rewrite::rewrite(
        image,
        &mut state,
        &objects,
        &plan,
        &mut writes,
        options.lld,
        dead_reloc,
    )?;
    let headers = headers::rewrite(image, &mut state, first, &tables, symbols, &mut writes)?;
    state.imports.retain(|name| !options_unimported.contains(name));
    state.imports.extend(imports.iter().map(|import| import.name.clone()));
    // Each record on a core of its own: one is of all an object's bytes
    // (its signature), and an edit of mold changes 42 objects.
    use rayon::iter::{IndexedParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _};
    let records = (changed.par_iter().zip(debug).enumerate())
        .map(|(k, (changed, debug))| apply::record(changed, &plan, k, debug, machine.stub_size()));
    let records: Vec<_> = records.collect();
    let placed: rustc_hash::FxHashSet<&str> = changed.iter().map(|changed| changed.key.as_str()).collect();
    state.objects.retain(|object| !placed.contains(object.key.as_str()));
    state.objects.extend(records);
    let length = state.end().max(data.len() as u64);
    state.output_size = length;
    let unexported = exported.map(|e| e.removed).unwrap_or_default();
    Ok(Patched {
        writes,
        gnu_call_deltas: plan.gnu_call_deltas,
        gnu_calls_changed: plan.gnu_calls_changed,
        length,
        build_id: headers.build_id,
        state,
        unexported,
    })
}
