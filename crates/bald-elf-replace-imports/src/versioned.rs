//! An explicit version reference has a different spelling in an input and
//! in `.dynsym`. The plain-name proofs must not overlook one that went.
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::Shelf;
use bald_elf_replace_object::Object;
use bald_elf_types::{SHN_UNDEF, STB_LOCAL};

pub fn prove(image: &Image<'_>, changed: &[Changed<'_>], shelf: &Shelf<'_, '_, '_>) -> Result<(), String> {
    let Some(table) = image.dynsym.filter(|_| image.elf.find(b".gnu.version").is_some()) else {
        return Ok(());
    };
    let symbols = image.elf.symbols(table).ok_or("the image's .dynsym is malformed")?;
    for (index, symbol) in symbols.iter().enumerate().skip(1) {
        if symbol.shndx != u32::from(SHN_UNDEF) {
            continue;
        }
        let Some(version) = image.import_version(index as u32)? else {
            continue;
        };
        let name = image.elf.symbol_name(table, *symbol).ok_or("an imported name is malformed")?;
        let mut explicit = name.to_vec();
        explicit.push(b'@');
        explicit.extend_from_slice(version);
        // Reference scans elsewhere use the output's plain name. A full
        // link rebuilds both version requirements and weak binding when a
        // changed object drops its exact, version-pinned reference.
        if changed.iter().any(|c| {
            c.old.present.is_none() && shelf.previously_named(&c.key, &explicit) && !retained(&c.object, &explicit)
        }) {
            return Err(format!("{} loses an explicit version reference", String::from_utf8_lossy(&explicit)));
        }
    }
    Ok(())
}

fn retained(object: &Object<'_>, name: &[u8]) -> bool {
    object.symbols.iter().enumerate().any(|(i, symbol)| {
        symbol.shndx == u32::from(SHN_UNDEF) && symbol.binding() != STB_LOCAL && object.symbol_name(i) == name
    })
}

#[cfg(test)]
mod tests;
