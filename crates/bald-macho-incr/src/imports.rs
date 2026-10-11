//! Find the dylib a new import comes from, as the full link would: the
//! first loaded dylib exporting it as its own, else the first re-exporting
//! it, by the image's own load commands.

use bald_input_load::InputContext;
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_tables::relocate::Fixup;
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::PathBuf;

/// A dylib's own exports, and those it re-exports.
type Exports = (FxHashSet<Vec<u8>>, FxHashSet<Vec<u8>>);

/// New bytes by file offset, and fixups by address.
type Contents = (Vec<(u64, Vec<u8>)>, Vec<(u64, Fixup)>);

/// Where the link found dylibs: the SDK, and `-dylib_file` overrides.
pub struct DylibSearch<'a> {
    pub syslibroot: &'a Option<PathBuf>,
    pub overrides: &'a [(String, PathBuf)],
}

fn locate(search: &DylibSearch<'_>, install: &str) -> Option<PathBuf> {
    (search.overrides.iter().rev())
        .find(|(name, _)| name == install)
        .map(|(_, path)| path.clone())
        .or_else(|| bald_macho_driver_dylibs::tbd_for_install_name(search.syslibroot, install))
        .or_else(|| {
            let path = PathBuf::from(install);
            path.exists().then_some(path)
        })
}

/// A dylib's exports: its own, and those of the libraries it re-exports.
fn exports(context: &InputContext<'_>, search: &DylibSearch<'_>, install: &str) -> Option<Exports> {
    let parse = |install: &str| -> Option<bald_macho_dylib::MachoDylib> {
        let path = locate(search, install)?;
        let data = bald_input_load::mmap_input(context, &path).ok()?;
        if bald_macho_dylib::is_tbd(data) {
            bald_macho_dylib::parse_tbd_bytes(&path, data, Some("arm64"), &|_| true).ok()
        } else {
            bald_macho_dylib::parse_dylib_bytes(
                &path.display().to_string(),
                data,
                bald_macho_types::CPU_TYPE_ARM64,
            )
            .ok()
        }
    };
    let dylib = parse(install)?;
    let own_count = dylib.own_exports.min(dylib.exports.len());
    let own: FxHashSet<Vec<u8>> = dylib.exports[..own_count].iter().cloned().collect();
    let mut reexported: FxHashSet<Vec<u8>> = dylib.exports[own_count..].iter().cloned().collect();
    let mut queue = dylib.reexported;
    let mut seen = FxHashSet::default();
    while let Some(name) = queue.pop() {
        if seen.len() >= 64 || !seen.insert(name.clone()) {
            continue;
        }
        if let Some(nested) = parse(&name) {
            reexported.extend(nested.exports);
            queue.extend(nested.reexported);
        }
    }
    Some((own, reexported))
}

/// Each of `names` with the ordinal of the dylib it binds to.
pub fn resolve(
    context: &InputContext<'_>,
    image: &OutputImage,
    search: &DylibSearch<'_>,
    names: &[String],
) -> Result<FxHashMap<String, i64>, String> {
    let libraries: Vec<Exports> = (image.dylibs.iter())
        .map(|install| {
            exports(context, search, install).ok_or_else(|| format!("{install} cannot be read"))
        })
        .collect::<Result<_, String>>()?;
    let mut found = FxHashMap::default();
    for name in names {
        let bytes = name.as_bytes();
        let ordinal = (libraries.iter().position(|(own, _)| own.contains(bytes)))
            .or_else(|| {
                libraries
                    .iter()
                    .position(|(_, reexported)| reexported.contains(bytes))
            })
            .ok_or_else(|| format!("no linked dylib exports {name}"))?;
        found.insert(name.clone(), ordinal as i64 + 1);
    }
    Ok(found)
}

/// The new entries' bytes by file offset, and the binds their GOT
/// entries need.
pub fn contents(
    slots: &[bald_macho_incr_slots::NewSlots],
    image: &bald_macho_incr_image::image::OutputImage,
) -> Result<Contents, String> {
    let (mut writes, mut fixups) = (Vec::new(), Vec::new());
    for slot in slots {
        let got = slot.got;
        if let Some(stub) = slot.stub {
            let mut code = vec![0; bald_macho_incr_slots::STUB_SIZE as usize];
            bald_macho_core::write_stub(&mut code, bald_macho_core::Arch::Arm64, 0, stub, got);
            writes.push((
                image
                    .file_offset(stub)
                    .ok_or("a stub lies outside the file")?,
                code,
            ));
        }
        if !slot.new_got {
            continue;
        }
        let at = image
            .file_offset(got)
            .ok_or("a GOT entry lies outside the file")?;
        // An entry for a name this image defines holds its address.
        if let Some(target) = slot.local {
            writes.push((at, target.to_le_bytes().to_vec()));
            fixups.push((
                got,
                Fixup::Rebase {
                    target: target - image.base(),
                },
            ));
            continue;
        }
        writes.push((at, vec![0; 8]));
        fixups.push((
            got,
            Fixup::Bind {
                name: slot.name.clone(),
                addend: 0,
                ordinal: slot.ordinal,
                weak: slot.weak,
            },
        ));
    }
    Ok((writes, fixups))
}
