//! What only the image can say of how its link binds a name: whether it
//! leaves a weak reference nothing defines to the loader, with a dynamic
//! symbol, or binds it to zero itself (the options and the target decide;
//! the image shows which they chose), and which shared-library variables
//! it holds copies of.
use bald_elf_replace::Changed;
use bald_elf_replace_elf::Symbol;
use bald_elf_replace_image::Image;
use bald_elf_types::{
    R_AARCH64_ADR_GOT_PAGE, R_AARCH64_CALL26, R_AARCH64_JUMP26, R_AARCH64_LD64_GOT_LO12_NC, R_X86_64_GOTPCREL,
    R_X86_64_GOTPCRELX, R_X86_64_PLT32, R_X86_64_REX_GOTPCRELX, SHN_UNDEF, STB_WEAK,
};
use rustc_hash::FxHashSet;

/// Fail where a changed object named a variable the image holds a copy of
/// and no longer reads it directly. A link copies a shared library's
/// variable into the image only while some object reads it without the
/// GOT: without its last such read a full link imports the variable
/// instead, and what the object read before the cache does not say.
pub(crate) fn copies_still_read(
    image: &Image<'_>,
    changed: &[Changed<'_>],
    named: &dyn Fn(&str, &[u8]) -> bool,
) -> Result<(), String> {
    use bald_elf_types::{R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_PC32, SHF_WRITE};
    for name in image.copied_names()? {
        for c in changed.iter().filter(|c| c.old.present.is_none() && named(&c.key, name)) {
            let reads = (0..c.object.elf.sections.len()).any(|section| {
                let writable = c.object.elf.sections[section].flags & SHF_WRITE != 0;
                c.object.applied_relocations_of(section).iter().any(|rela| {
                    c.object.symbol_name(rela.sym as usize) == name
                        && (matches!(rela.kind, R_X86_64_PC32 | R_X86_64_32 | R_X86_64_32S | 24)
                            || rela.kind == R_X86_64_64 && !writable)
                })
            });
            if !reads {
                let name = String::from_utf8_lossy(name);
                return Err(format!("the last direct read of {name} may have gone, and its copy with it"));
            }
        }
    }
    Ok(())
}

/// Fail where a name the changed objects newly define is one the image
/// holds as a local outside them. A link that makes hidden definitions
/// local (LLD's, one that exports dynamically, one with a version script)
/// leaves another object's definition of the name so: a strong one that
/// wins over the changed object's weak one, which a full link finds.
pub(crate) fn shadowed(image: &Image<'_>, changed: &[Changed<'_>], new: &FxHashSet<Vec<u8>>) -> Result<(), String> {
    let Some(table) = image.symtab.filter(|_| !new.is_empty()) else {
        return Ok(());
    };
    let own = |address: u64| {
        let within = |&(at, size, _): &(u64, u64, bool)| at <= address && address < at.saturating_add(size.max(1));
        changed.iter().any(|c| c.old.ranges.iter().any(within))
    };
    for symbol in image.symbols().ok_or("the image symbols are unreadable")? {
        if symbol.binding() != bald_elf_types::STB_LOCAL || !symbol.in_section() || matches!(symbol.kind(), 3 | 4) {
            continue;
        }
        let name = image.elf.symbol_name(table, *symbol).unwrap_or_default();
        if new.contains(name) && !(symbol.kind() != bald_elf_types::STT_TLS && own(symbol.value)) {
            let name = String::from_utf8_lossy(name);
            return Err(format!("{name} is also a local of the image, which a full link may choose"));
        }
    }
    Ok(())
}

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
                // No type of one machine is a number the other uses.
                let got = matches!(
                    rela.kind,
                    R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX | R_X86_64_PLT32
                ) || matches!(
                    rela.kind,
                    R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC | R_AARCH64_CALL26 | R_AARCH64_JUMP26
                );
                if !got && unbound.contains(c.object.symbol_name(rela.sym as usize)) {
                    return Err("a weak reference nothing defines needs a full link to bind".into());
                }
            }
        }
    }
    Ok(true)
}
