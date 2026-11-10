//! Re-place changed ELF objects in added image segments; see `docs/elf-incremental.md`.
mod apply;
use bald_elf_replace_headers as headers;
pub mod layout;
mod symtab;
mod tables;
use bald_elf_replace_elf::Writes;
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Areas, Cursor, Old};
use bald_elf_replace_state::{Area, State};
use bald_elf_types::EM_X86_64;
pub struct Changed<'a> {
    pub key: String,
    pub hash: u64,
    pub object: Object<'a>,
    pub old: Old,
}
pub struct Options<'a> {
    pub gc: bool,
    pub relax: bool,
    pub lld: bool,
    pub dead_reloc: &'a [(String, u64)],
    pub unused: rustc_hash::FxHashSet<Vec<u8>>,
    /// The names the changed objects newly define that the link exports,
    /// when the patch may change what the image exports.
    pub exports: Option<rustc_hash::FxHashSet<Vec<u8>>>,
}
pub struct Patched {
    pub writes: Writes,
    pub length: u64,
    pub build_id: Option<(u64, usize)>,
    pub state: State,
    /// The exported names the patch removed.
    pub unexported: Vec<Vec<u8>>,
}
fn cursor(area: Area) -> Cursor {
    Cursor { next: area.vaddr + area.used, end: area.end() }
}
pub fn patch(
    image: &Image<'_>,
    state: Option<State>,
    changed: &[Changed<'_>],
    options: &Options<'_>,
    generation: [u8; 16],
) -> Result<Patched, String> {
    let data = image.elf.data;
    if image.elf.header.machine != EM_X86_64 {
        return Err("only x86-64 images are re-placed".into());
    }
    if image.symtab.is_none() {
        return Err("the image has no symbol table".into());
    }
    // Cached placements cannot prove which observable GC table records died.
    if options.gc
        && image.elf.sections.iter().enumerate().any(|(i, section)| {
            let name = image.elf.section_name(i).unwrap_or_default();
            section.flags & bald_elf_types::SHF_LINK_ORDER != 0
                || (section.flags & bald_elf_types::SHF_ALLOC != 0
                    && !name.is_empty()
                    && (name[0].is_ascii_alphabetic() || name[0] == b'_')
                    && name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_'))
        })
    {
        return Err("GC table membership requires a full liveness pass".into());
    }
    let first = state.is_none();
    if first && image.spare_segments().len() < 3 {
        return Err("the image has no spare program headers".into());
    }
    let mut state = state.unwrap_or_else(|| layout::first(image, generation, data.len() as u64));
    let mut areas = Areas { code: cursor(state.code), rodata: cursor(state.rodata), data: cursor(state.data) };
    let objects: Vec<_> = changed.iter().map(|c| (&c.object, &c.old)).collect();
    let dead_reloc = options.dead_reloc;
    let exports = options.exports.as_ref();
    let options = bald_elf_replace_plan::Options {
        exports: exports.cloned(),
        gc: options.gc,
        pie: image.pie,
        relax: options.relax,
        lld: options.lld,
        unused: options.unused.clone(),
    };
    let plan = bald_elf_replace_plan::plan(image, &objects, &mut areas, &options)?;
    let mut writes = Writes::default();
    let applied = apply::apply(image, &state, &objects, &plan, &areas, &options, &mut writes)?;
    state.code.used = areas.code.next - state.code.vaddr;
    state.rodata.used = areas.rodata.next - state.rodata.vaddr;
    state.data.used = areas.data.next - state.data.vaddr;
    let symbols = symtab::rewrite(image, &state, &objects, &plan)?;
    let retired = objects.iter().flat_map(|(_, old)| old.globals.keys().map(Vec::as_slice)).collect();
    let exported = bald_elf_replace_dynsym::rewrite(
        image,
        &mut state,
        &bald_elf_replace_dynsym::Exports {
            retired,
            defined: &symbols.defined,
            added: exports,
            unused: &options.unused,
        },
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
    for ((k, changed), debug) in changed.iter().enumerate().zip(debug) {
        state.objects.retain(|object| object.key != changed.key);
        state.objects.push(apply::record(changed, &plan, k, debug));
    }
    let length = state.end().max(data.len() as u64);
    state.output_size = length;
    let unexported = exported.map(|e| e.removed).unwrap_or_default();
    Ok(Patched { writes, length, build_id: headers.build_id, state, unexported })
}
