//! The re-placing ELF patch (`docs/elf-incremental.md`): lay the changed
//! objects out again in segments added to the image, relocate them, and
//! bring the image's tables up to date.

mod apply;
use bald_elf_replace_headers as headers;
mod layout;
mod symtab;
mod tables;

use bald_elf_replace_elf::Writes;
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Areas, Cursor, Old};
use bald_elf_replace_state::{Area, State};
use bald_elf_types::EM_X86_64;

/// A changed object, and where it is in the image now.
pub struct Changed<'a> {
    pub key: String,
    pub hash: u64,
    pub object: Object<'a>,
    pub old: Old,
}

pub struct Options {
    pub lld: bool,
    pub gc: bool,
    pub relax: bool,
    pub lld: bool,
    /// Globals the changed objects may stop defining: nothing else uses them.
    pub unused: rustc_hash::FxHashSet<Vec<u8>>,
}

/// What a patch writes, and the file's new length. A build ID's descriptor,
/// if the image has one, is to be filled in once these are written.
pub struct Patched {
    pub writes: Writes,
    pub length: u64,
    pub build_id: Option<(u64, usize)>,
    pub state: State,
}

fn cursor(area: Area) -> Cursor {
    Cursor {
        next: area.vaddr + area.used,
        end: area.end(),
    }
}

/// Patch `data`, the image, for `changed`.
pub fn patch(
    data: &[u8],
    state: Option<State>,
    changed: &[Changed<'_>],
    options: &Options,
    generation: [u8; 16],
) -> Result<Patched, String> {
    let image = Image::parse(data)?;
    if image.elf.header.machine != EM_X86_64 {
        return Err("only x86-64 images are re-placed".into());
    }
    if image.symtab.is_none() {
        return Err("the image has no symbol table".into());
    }
    let first = state.is_none();
    if first && image.spare_segments().len() < 3 {
        return Err("the image has no spare program headers".into());
    }
    let mut state = state.unwrap_or_else(|| layout::first(&image, generation, data.len() as u64));
    let mut areas = Areas {
        code: cursor(state.code),
        rodata: cursor(state.rodata),
        data: cursor(state.data),
    };
    let objects: Vec<_> = changed.iter().map(|c| (&c.object, &c.old)).collect();
    let options = bald_elf_replace_plan::Options {
        lld: options.lld,
        gc: options.gc,
        pie: image.pie,
        relax: options.relax,
        lld: options.lld,
        unused: options.unused.clone(),
    };
    let plan = bald_elf_replace_plan::plan(&image, &objects, &mut areas, &options)?;
    let mut writes = Writes::default();
    let applied = apply::apply(
        &image,
        &state,
        &objects,
        &plan,
        &areas,
        &options,
        &mut writes,
    )?;
    // What the patch leaves for the next one, and its section headers say.
    state.code.used = areas.code.next - state.code.vaddr;
    state.rodata.used = areas.rodata.next - state.rodata.vaddr;
    state.data.used = areas.data.next - state.data.vaddr;
    let tables = tables::rewrite(
        &image,
        &mut state,
        first,
        &objects,
        &plan,
        &applied,
        &mut writes,
    )?;
    let debug =
        bald_elf_replace_debug::rewrite::rewrite(&image, &mut state, &objects, &plan, &mut writes)?;
    let symbols = symtab::rewrite(&image, &state, &objects, &plan, &tables)?;
    let headers = headers::rewrite(&image, &mut state, first, &tables, symbols, &mut writes)?;
    for ((k, changed), debug) in changed.iter().enumerate().zip(debug) {
        state.objects.retain(|object| object.key != changed.key);
        // An object that went away leaves an empty record: the cache still
        // has the one its full link made.
        state.objects.push(apply::record(changed, &plan, k, debug));
    }
    let length = state.end().max(data.len() as u64);
    state.output_size = length;
    Ok(Patched {
        writes,
        length,
        build_id: headers.build_id,
        state,
    })
}
