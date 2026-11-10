//! Whether the image's link leaves a weak reference nothing defines to the
//! loader, with a dynamic symbol, or binds it to zero itself. The options
//! and the target decide; the image shows which they chose.
use bald_elf_replace::Changed;
use bald_elf_replace_elf::Symbol;
use bald_elf_replace_image::Image;
use bald_elf_types::{
    R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_PLT32, R_X86_64_REX_GOTPCRELX, SHN_UNDEF, STB_WEAK,
};
use rustc_hash::FxHashSet;

/// Whether the names of `unbound`, which the changed objects refer to
/// weakly and nothing defines, become weak imports. An image whose own
/// such names tell both ways or neither, and a reference the link may
/// bind either way, take a full link to decide.
pub(crate) fn published(
    image: &Image<'_>,
    table: usize,
    symbols: &[Symbol],
    changed: &[Changed<'_>],
    unbound: &FxHashSet<&[u8]>,
) -> Result<bool, String> {
    let dynamic = image.dynsym.ok_or("the image has no dynamic symbols")?;
    let imported: FxHashSet<&[u8]> = (image.elf.symbols(dynamic).ok_or("the image's .dynsym is malformed")?.iter())
        .filter(|symbol| symbol.shndx == u32::from(SHN_UNDEF))
        .filter_map(|symbol| image.elf.symbol_name(dynamic, *symbol))
        .collect();
    let unresolved = |symbol: &&Symbol| symbol.shndx == u32::from(SHN_UNDEF) && symbol.binding() == STB_WEAK;
    let (mut left, mut bound) = (0, 0);
    for name in symbols.iter().filter(unresolved).filter_map(|symbol| image.elf.symbol_name(table, *symbol)) {
        // The symbol table names an import with its version.
        let name = name.split(|&byte| byte == b'@').next().unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        *(if imported.contains(name) { &mut left } else { &mut bound }) += 1;
    }
    match (left, bound) {
        (0, 0) => return Err("the image does not show how its link binds a weak reference nothing defines".into()),
        (0, _) => return Ok(false),
        (_, 0) => {}
        _ => return Err("the image binds weak references nothing defines in more than one way".into()),
    }
    // A load through the GOT and a call are the loader's to bind; what
    // other forms get depends on more than the image shows.
    for c in changed.iter().filter(|c| c.old.present.is_none()) {
        for section in 0..c.object.elf.sections.len() {
            for rela in c.object.applied_relocations_of(section) {
                let got = matches!(
                    rela.kind,
                    R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX | R_X86_64_PLT32
                );
                if !got && unbound.contains(c.object.symbol_name(rela.sym as usize)) {
                    return Err("a weak reference nothing defines needs a full link to bind".into());
                }
            }
        }
    }
    Ok(true)
}
