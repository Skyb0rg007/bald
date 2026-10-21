//! Read the `.rsrc` directory of a precompiled resource object (windres's
//! one `.rsrc`, cvtres's `.rsrc$01` tree and `.rsrc$02` data) back into
//! resources, so several objects merge into one directory as lld and GNU
//! ld merge them.
use anyhow::{Context, Result, ensure};
use bald_binary_read::{read_u16_le as u16_at, read_u32_le as u32_at};
use bald_coff::CoffObject;

use super::coff::{Name, Resource};

/// Whether `object` carries a resource tree.
pub(super) fn has_resources(object: &CoffObject<'_>) -> bool {
    root(object).is_some()
}

/// The section holding the root directory: `.rsrc` or `.rsrc$01`.
fn root(object: &CoffObject<'_>) -> Option<usize> {
    (0..object.sections.len())
        .filter(|&index| {
            let name = object.section_name_at(index);
            name == b".rsrc" || name.starts_with(b".rsrc$")
        })
        .min_by_key(|&index| object.section_name_at(index))
}

/// The resources of `object`; its `.rsrc` sections are left out of the
/// image, since the merged tree replaces them.
pub(super) fn take<'a>(object: &mut CoffObject<'a>) -> Result<Vec<Resource<'a>>> {
    let Some(section) = root(object) else {
        return Ok(Vec::new());
    };
    let resources = read(object, section)
        .with_context(|| format!("{}: malformed .rsrc resource directory", object.name))?;
    for index in 0..object.sections.len() {
        let name = object.section_name_at(index);
        if name == b".rsrc" || name.starts_with(b".rsrc$") {
            object.discard_section(index);
        }
    }
    Ok(resources)
}

fn read<'a>(object: &CoffObject<'a>, section: usize) -> Result<Vec<Resource<'a>>> {
    let tree = object.section_data(&object.sections[section]);
    let mut resources = Vec::new();
    // A tree reaches each directory once; a shared one multiplies the walk.
    let mut seen = std::collections::HashSet::from([0]);
    let mut child = |offset| {
        child(offset).and_then(|at| {
            ensure!(seen.insert(at), "a resource directory is shared");
            Ok(at)
        })
    };
    for (typ, types) in directory(tree, 0)? {
        let types = child(types)?;
        for (name, names) in directory(tree, types)? {
            let names = child(names)?;
            for (language, leaf) in directory(tree, names)? {
                ensure!(leaf & 0x8000_0000 == 0, "a language entry is a directory");
                let Name::Id(language) = language else {
                    anyhow::bail!("a language entry is named");
                };
                let leaf = leaf as usize;
                let size = u32_at(tree, leaf + 4).context("truncated data entry")? as usize;
                let codepage = u32_at(tree, leaf + 8).context("truncated data entry")?;
                let addend = u32_at(tree, leaf).context("truncated data entry")?;
                let relocation = object
                    .relocs(section)
                    .find(|relocation| relocation.virtual_address as usize == leaf)
                    .context("a data entry has no relocation")?;
                let symbol = object
                    .symbols
                    .get(relocation.symbol.index())
                    .context("relocation symbol is outside the symbol table")?;
                let target = usize::try_from(symbol.section_number)
                    .ok()
                    .and_then(|number| object.sections.get(number.checked_sub(1)?))
                    .context("resource data is not in a section")?;
                let start = symbol.value as usize + addend as usize;
                let data = object
                    .section_data(target)
                    .get(start..start.saturating_add(size))
                    .context("resource data is outside its section")?;
                resources.push(Resource {
                    typ: typ.clone(),
                    name: name.clone(),
                    language,
                    data,
                    codepage,
                });
            }
        }
    }
    Ok(resources)
}

fn child(offset: u32) -> Result<usize> {
    ensure!(offset & 0x8000_0000 != 0, "a type or name entry is a leaf");
    Ok((offset & 0x7fff_ffff) as usize)
}

/// The entries of the directory at `at`: each name and its offset field.
fn directory(tree: &[u8], at: usize) -> Result<Vec<(Name, u32)>> {
    let named = u16_at(tree, at + 12).context("truncated directory")?;
    let ids = u16_at(tree, at + 14).context("truncated directory")?;
    (0..usize::from(named) + usize::from(ids))
        .map(|index| {
            let entry = at + 16 + index * 8;
            let id = u32_at(tree, entry).context("truncated directory")?;
            let offset = u32_at(tree, entry + 4).context("truncated directory")?;
            let name = if id & 0x8000_0000 != 0 {
                let string = (id & 0x7fff_ffff) as usize;
                let length = u16_at(tree, string).context("truncated name")?;
                Name::String(
                    (0..usize::from(length))
                        .map(|i| u16_at(tree, string + 2 + i * 2).context("truncated name"))
                        .collect::<Result<_>>()?,
                )
            } else {
                Name::Id(u16::try_from(id).context("resource ID is too large")?)
            };
            Ok((name, offset))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_trees_read_back_and_leave_the_image() {
        let res = super::super::manifest_resource(b"<xml/>", 7).unwrap();
        let mut duplicates = Vec::new();
        let bytes = super::super::coff::object(
            std::slice::from_ref(&res),
            &[],
            Vec::new(),
            0x8664,
            0,
            &mut duplicates,
        )
        .unwrap();
        let mut object = CoffObject::parse("r.o", &bytes).unwrap();
        assert!(has_resources(&object));
        let resources = take(&mut object).unwrap();
        assert_eq!(resources.len(), 1);
        let resource = &resources[0];
        assert!(resource.typ == Name::Id(24) && resource.name == Name::Id(7));
        assert_eq!(
            (resource.language, resource.data),
            (0x409, b"<xml/>".as_slice())
        );
        assert!(object.is_droppable_section(0));
    }
}
