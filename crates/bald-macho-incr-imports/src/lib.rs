//! Find the dylib a new import comes from, as the full link would: the
//! first strong provider in dependency lookup order, including private re-exports,
//! or the first weak provider if none is strong. One from a public library that is
//! re-exported but not loaded needs a full link, which loads it.

mod declarations;
pub mod policy;
pub mod strength;

use bald_input_load::InputContext;
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_slots::NewSlots;
use bald_macho_incr_tables::relocate::Fixup;
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::PathBuf;

/// A dylib's own exports, those of the public libraries it re-exports
/// (which a full link links directly), and those of the others.
struct Exports {
    own: FxHashSet<Vec<u8>>,
    public: FxHashSet<Vec<u8>>,
    reexported: FxHashSet<Vec<u8>>,
    weak: FxHashSet<Vec<u8>>,
    tlv: FxHashSet<Vec<u8>>,
}

/// New bytes by file offset, and fixups by address.
type Contents = (Vec<(u64, Vec<u8>)>, Vec<(u64, Fixup)>);

/// Where the link found dylibs: the SDK, and `-dylib_file` overrides.
pub struct DylibSearch<'a> {
    pub(crate) syslibroot: &'a [PathBuf],
    pub(crate) implicit_dylibs: bool,
    pub platform: u32,
    pub(crate) overrides: &'a [(String, PathBuf)],
    min_os: Option<u32>,
    loader: Option<&'a std::path::Path>,
    recorded: std::cell::OnceCell<FxHashMap<String, Option<PathBuf>>>,
}

impl<'a> DylibSearch<'a> {
    pub fn new(
        syslibroot: &'a [PathBuf],
        overrides: &'a [(String, PathBuf)],
        implicit_dylibs: bool,
        platform: u32,
    ) -> Self {
        Self {
            syslibroot,
            overrides,
            implicit_dylibs,
            platform,
            min_os: None,
            loader: None,
            recorded: std::cell::OnceCell::new(),
        }
    }

    pub fn with_loader(mut self, loader: Option<&'a std::path::Path>) -> Self {
        self.loader = loader;
        self
    }
    /// Match SDK export directives to the full link's deployment target.
    pub fn with_min_os(mut self, min_os: u32) -> Self {
        self.min_os = Some(min_os);
        self
    }

    /// Install names need not exist on the build machine. Recover their proven
    /// source files only when normal lookup fails, once per patch.
    fn recorded_path(
        &self,
        context: &InputContext<'_>,
        (arch, subtype): (bald_macho_core::Arch, i32),
        install: &str,
    ) -> Option<PathBuf> {
        let paths = self.recorded.get_or_init(|| {
            let mut paths: FxHashMap<String, Option<PathBuf>> = FxHashMap::default();
            let Some(loaded) = context.cache_read().loaded() else {
                return paths;
            };
            let Some(mut notes) = bald_input_cache_notes::DecodedCacheNotes::decode(loaded.notes, loaded.notes_off)
            else {
                return paths;
            };
            for _ in 0..notes.counts.notes {
                let Some(note) = notes.cursor.next_note() else {
                    break;
                };
                let path = PathBuf::from(note.path);
                let Ok(data) = bald_input_load::mmap_input(context, &path) else {
                    continue;
                };
                let library = if bald_macho_dylib::is_tbd(data) {
                    bald_macho_dylib::parse_tbd_metadata_bytes(
                        &path,
                        data,
                        Some(&format!("{}-{}", arch_name(arch), bald_macho_tbd_syntax::platform_name(self.platform))),
                    )
                } else {
                    // Ordinary object files dominate the notes; do not parse them.
                    if data.get(12..16) != Some(&bald_macho_types::MH_DYLIB.to_le_bytes())
                        && data.get(..4) == Some(&0xfeed_facfu32.to_le_bytes())
                    {
                        continue;
                    }
                    bald_macho_dylib::parse_dylib_bytes(note.path, data, arch.cputype(), Some(subtype))
                };
                if let Ok(library) = library {
                    paths
                        .entry(library.install_name)
                        .and_modify(|source| {
                            if source.as_ref() != Some(&path) {
                                *source = None;
                            }
                        })
                        .or_insert(Some(path));
                }
            }
            paths
        });
        paths.get(install)?.clone()
    }
}

fn arch_name(arch: bald_macho_core::Arch) -> &'static str {
    match arch {
        bald_macho_core::Arch::Arm64 => "arm64",
        bald_macho_core::Arch::X86_64 => "x86_64",
    }
}

fn locate(context: &InputContext<'_>, search: &DylibSearch<'_>, install: &str) -> Option<PathBuf> {
    (search.overrides.iter().rev())
        .find(|(name, _)| name == install)
        .map(|(_, path)| path.clone())
        .or_else(|| {
            bald_macho_dylib_search::tbd_for_install_name(search.syslibroot, install, |path| {
                bald_input_probe::exists(context.cache_recorder(), path)
            })
        })
        .or_else(|| {
            let path = PathBuf::from(install);
            bald_input_probe::exists(context.cache_recorder(), &path).then_some(path)
        })
}

fn parse(
    (arch, subtype): (bald_macho_core::Arch, i32),
    context: &InputContext<'_>,
    search: &DylibSearch<'_>,
    install: &str,
    needed: Option<&FxHashSet<&[u8]>>,
) -> Option<bald_macho_dylib::MachoDylib> {
    let path = locate(context, search, install).or_else(|| search.recorded_path(context, (arch, subtype), install))?;
    let data = bald_input_load::mmap_input(context, &path).ok()?;
    let mut dylib = if bald_macho_dylib::is_tbd(data) {
        bald_macho_dylib::parse_tbd_bytes(
            &path,
            data,
            Some(&format!("{}-{}", arch_name(arch), bald_macho_tbd_syntax::platform_name(search.platform))),
            &|name| needed.is_none_or(|names| names.contains(name)) || name.starts_with(b"$ld$"),
        )
        .ok()
    } else {
        bald_macho_dylib::parse_dylib_bytes(&path.display().to_string(), data, arch.cputype(), Some(subtype)).ok()
    }?;
    if dylib.exports.iter().any(|name| name.starts_with(b"$ld$")) {
        let install_name = dylib.install_name.clone();
        let inlined_names: Vec<_> = dylib.inlined.iter().map(|lib| lib.install_name.clone()).collect();
        let moved = bald_macho_dylib_directives::apply(
            &mut dylib,
            bald_macho_dylib_directives::Target { platform: search.platform, min_os: search.min_os? },
        );
        // Changing library ownership still needs the full link's load-command
        // planning. Hide/add directives only change this provider's exports.
        if !dylib.warnings.is_empty()
            || !moved.is_empty()
            || dylib.install_name != install_name
            || dylib.inlined.iter().zip(&inlined_names).any(|(lib, name)| &lib.install_name != name)
        {
            return None;
        }
    }
    Some(dylib)
}

/// A dylib's exports: its own, and those of the libraries it re-exports.
fn exports(
    (arch, subtype): (bald_macho_core::Arch, i32),
    context: &InputContext<'_>,
    search: &DylibSearch<'_>,
    install: &str,
    needed: &FxHashSet<&[u8]>,
) -> Option<Exports> {
    let dylib = parse((arch, subtype), context, search, install, Some(needed))?;
    let mut tlv: FxHashSet<Vec<u8>> = dylib.thread_local_exports.iter().cloned().collect();
    let strong_own = bald_macho_driver_dylibs::strong_own_exports(&dylib, &dylib.exports);
    let mut excluded_weak = Vec::new();
    let own_count =
        dylib.inlined.first().map_or(dylib.own_exports, |library| library.exports.start).min(dylib.exports.len());
    let mut public = FxHashSet::default();
    // An inlined public library the stub re-exports is its own dylib.
    let mut inlined = vec![false; dylib.exports.len()];
    for library in &dylib.inlined {
        if !library.reexported {
            excluded_weak.push(library.weak_exports.clone());
            for index in library.exports.clone() {
                inlined[index] = true;
            }
        } else if search.implicit_dylibs
            && !library.allowable_clients
            && bald_macho_dylib_search::is_public_location(&library.install_name)
        {
            excluded_weak.push(library.weak_exports.clone());
            for index in library.exports.clone() {
                inlined[index] = true;
                public.insert(dylib.exports[index].clone());
            }
        }
    }
    // Splitting an inlined public library also splits its weak identities.
    // A weak public copy must not weaken the parent's own strong export.
    let mut weak: FxHashSet<Vec<u8>> = dylib
        .weak_exports
        .into_iter()
        .enumerate()
        .filter(|(index, name)| {
            needed.contains(name.as_slice())
                && !strong_own.contains(name.as_slice())
                && !excluded_weak.iter().any(|range| range.contains(index))
        })
        .map(|(_, name)| name)
        .collect();
    let own: FxHashSet<Vec<u8>> = dylib.exports[..own_count].iter().cloned().collect();
    let mut reexported: FxHashSet<Vec<u8>> = (dylib.exports[own_count..].iter().zip(&inlined[own_count..]))
        .filter(|(_, excluded)| !**excluded)
        .map(|(name, _)| name.clone())
        .collect();
    // Each re-exported library, and whether a public one re-exports it.
    let mut queue: Vec<(String, bool)> = (dylib.reexported.into_iter()).map(|name| (name, false)).collect();
    let mut seen = FxHashSet::default();
    while let Some((name, under_public)) = queue.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(nested) = parse((arch, subtype), context, search, &name, Some(needed)) {
            let public_here = search.implicit_dylibs
                && (under_public
                    || (bald_macho_dylib_search::is_public_location(&name) && nested.install_name == name));
            let into = if public_here { &mut public } else { &mut reexported };
            tlv.extend(nested.thread_local_exports);
            into.extend(nested.exports);
            if !public_here {
                weak.extend(nested.weak_exports.into_iter().filter(|name| !strong_own.contains(name.as_slice())));
            }
            queue.extend(nested.reexported.into_iter().map(|name| (name, public_here)));
        }
    }
    Some(Exports { own, public, reexported, weak, tlv })
}

fn loader_weak_exports(
    context: &InputContext<'_>,
    image: &OutputImage,
    search: &DylibSearch<'_>,
) -> Result<Vec<Vec<u8>>, String> {
    let Some(loader) = search.loader else {
        return Ok(Vec::new());
    };
    let bytes = bald_input_load::mmap_input(context, loader).map_err(|error| error.to_string())?;
    let (arch, subtype) = target(image);
    let library = bald_macho_dylib::parse_loader_bytes("bundle loader", bytes, arch.cputype(), Some(subtype))
        .map_err(|error| error.to_string())?;
    Ok(library.weak_exports)
}

/// Weak identities in loaded dylibs and their re-exports, as a full link sees them.
pub fn weak_exports(
    context: &InputContext<'_>,
    image: &OutputImage,
    search: &DylibSearch<'_>,
) -> Result<FxHashSet<Vec<u8>>, String> {
    let mut queue = image.dylibs.clone();
    let mut seen = FxHashSet::default();
    let mut weak: FxHashSet<_> = loader_weak_exports(context, image, search)?.into_iter().collect();
    while let Some(install) = queue.pop() {
        if !seen.insert(install.clone()) {
            continue;
        }
        let dylib =
            parse(target(image), context, search, &install, None).ok_or_else(|| format!("{install} cannot be read"))?;
        weak.extend(dylib.weak_exports);
        queue.extend(dylib.reexported);
    }
    Ok(weak)
}

/// Imported weak definitions selected by the same per-provider view as a full link.
pub fn imported_weak(
    context: &InputContext<'_>,
    image: &OutputImage,
    search: &DylibSearch<'_>,
    fixups: &[(u64, Fixup)],
    flat_providers: &FxHashMap<String, i64>,
) -> Result<FxHashSet<Vec<u8>>, String> {
    let mut imports: Vec<_> = fixups
        .iter()
        .filter_map(|(_, fixup)| match fixup {
            Fixup::Bind { name, ordinal, .. } => {
                // Flat lookup erased the chosen provider's ordinal. Recover
                // it before deciding whether that definition is weak.
                let provider = (*ordinal == i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_FLAT_LOOKUP))
                    .then(|| std::str::from_utf8(name).ok().and_then(|name| flat_providers.get(name)))
                    .flatten();
                Some((name.as_slice(), provider.copied().unwrap_or(*ordinal)))
            }
            Fixup::Rebase { .. } => None,
        })
        .collect();
    let needed: FxHashSet<_> = imports.iter().map(|&(name, _)| name).collect();
    let mut weak = FxHashSet::default();
    for (index, install) in image.dylibs.iter().enumerate() {
        if !imports.iter().any(|&(_, ordinal)| ordinal < 0 || ordinal == index as i64 + 1) {
            continue;
        }
        let library = exports(target(image), context, search, install, &needed)
            .ok_or_else(|| format!("{install} cannot be read"))?;
        for (name, ordinal) in &mut imports {
            if *ordinal == i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_FLAT_LOOKUP) {
                // Old imports need not pass through name resolution again.
                // Select their provider in this existing library traversal:
                // a later strong definition replaces an earlier weak one.
                if library.own.contains(*name) || library.reexported.contains(*name) {
                    if library.weak.contains(*name) {
                        weak.insert(name.to_vec());
                    } else {
                        weak.remove(*name);
                        *ordinal = index as i64 + 1;
                    }
                }
            } else if (*ordinal < 0 || *ordinal == index as i64 + 1) && library.weak.contains(*name) {
                weak.insert(name.to_vec());
            }
        }
    }
    if search.loader.is_some() && imports.iter().any(|&(_, ordinal)| ordinal == -1) {
        let all: FxHashSet<_> = loader_weak_exports(context, image, search)?.into_iter().collect();
        weak.extend(
            imports
                .iter()
                .filter(|&&(name, ordinal)| ordinal == -1 && all.contains(name))
                .map(|&(name, _)| name.to_vec()),
        );
    }
    Ok(weak)
}

/// Refuse a member an archive gained for the `needed` names it `defines`
/// when a linked dylib exports one: a full link searches libraries in
/// command-line order and binds a dylib's before an archive's after it.
pub fn unexported(
    (context, image, search): (&InputContext<'_>, &OutputImage, &DylibSearch<'_>),
    defines: &[String],
    needed: &[String],
) -> Result<(), String> {
    let names: FxHashSet<&[u8]> =
        (defines.iter()).filter(|name| needed.contains(name)).map(|name| name.as_bytes()).collect();
    for install in &image.dylibs {
        let library = exports(target(image), context, search, install, &names)
            .ok_or_else(|| format!("{install} cannot be read"))?;
        let exported =
            |name: &&&[u8]| [&library.own, &library.public, &library.reexported].iter().any(|set| set.contains(**name));
        if let Some(name) = names.iter().find(exported) {
            let name = String::from_utf8_lossy(name);
            return Err(format!("{name} is newly needed, and a dylib exports it too"));
        }
    }
    Ok(())
}

/// Each of `names` with the ordinal of the dylib it binds to.
pub(crate) fn providers(
    context: &InputContext<'_>,
    image: &OutputImage,
    search: &DylibSearch<'_>,
    names: &[String],
) -> Result<FxHashMap<String, i64>, String> {
    find_providers(context, image, search, names, &[], None)
}

fn find_providers(
    context: &InputContext<'_>,
    image: &OutputImage,
    search: &DylibSearch<'_>,
    names: &[String],
    optional: &[String],
    mut weak_providers: Option<&mut FxHashMap<String, i64>>,
) -> Result<FxHashMap<String, i64>, String> {
    let needed = names
        .iter()
        .chain(optional)
        .map(|name| if name.starts_with("_objc_msgSend$") { b"_objc_msgSend".as_slice() } else { name.as_bytes() })
        .collect();
    let libraries: Vec<Exports> = (image.dylibs.iter())
        .map(|install| {
            exports(target(image), context, search, install, &needed).ok_or_else(|| format!("{install} cannot be read"))
        })
        .collect::<Result<_, String>>()?;
    let mut found = FxHashMap::default();
    'names: for (index, name) in names.iter().chain(optional).enumerate() {
        let required = index < names.len();
        let bytes = if name.starts_with("_objc_msgSend$") { b"_objc_msgSend".as_slice() } else { name.as_bytes() };
        let (chosen, weak_choice) = match select_provider(&libraries, bytes) {
            Ok(choice) => choice,
            Err(()) => {
                if !required {
                    continue 'names;
                }
                return Err(format!("{name} needs a public re-export's own load command"));
            }
        };
        let Some(ordinal) = chosen else {
            if !required {
                continue;
            }
            return Err(format!("no linked dylib exports {name}"));
        };
        let ordinal = ordinal as i64 + 1;
        if weak_choice && let Some(providers) = weak_providers.as_deref_mut() {
            providers.insert(name.clone(), ordinal);
            found.insert(name.clone(), -3);
        } else {
            found.insert(name.clone(), ordinal);
        }
    }
    Ok(found)
}

/// Private re-exports share their parent's lookup position, as in the full
/// dylib plan. A later strong export replaces an earlier weak one regardless
/// of whether either symbol came from the dependency itself or a re-export.
fn select_provider(libraries: &[Exports], name: &[u8]) -> Result<(Option<usize>, bool), ()> {
    let mut chosen = None;
    let mut weak_choice = false;
    for (index, library) in libraries.iter().enumerate() {
        if (library.own.contains(name) || library.reexported.contains(name)) && (chosen.is_none() || weak_choice) {
            let weak = library.weak.contains(name);
            if chosen.is_none() || !weak {
                chosen = Some(index);
                weak_choice = weak;
            }
        }
        // Public re-exports have their own load commands. Only defer when
        // their lookup position can affect the provider being selected.
        if (chosen.is_none() || weak_choice) && library.public.contains(name) {
            return Err(());
        }
        if chosen.is_some() && !weak_choice {
            break;
        }
    }
    Ok((chosen, weak_choice))
}

/// Binding ordinals and the provider identities used to update load policy.
pub struct Resolution {
    pub imports: FxHashMap<String, i64>,
    pub providers: FxHashMap<String, i64>,
}

/// Resolve new names, retaining flat-namespace provider identities for
/// policy checks. Optional old names share this parse but need not resolve.
pub fn resolve(
    context: &InputContext<'_>,
    image: &OutputImage,
    search: &DylibSearch<'_>,
    names: &[String],
    optional: &[String],
) -> Result<Resolution, String> {
    let flags = u32::from_le_bytes(image.head[24..28].try_into().unwrap_or_default());
    let mut weak_providers = FxHashMap::default();
    let mut found = find_providers(
        context,
        image,
        search,
        names,
        optional,
        // Chained fixups look a weak definition up by coalescing (-3), in
        // either namespace.
        image.dyld_info.is_none().then_some(&mut weak_providers),
    )?;
    let root = names.iter().find(|name| name.starts_with("_objc_msgSend$")).and_then(|name| found.get(name)).copied();
    if let Some(ordinal) = root {
        found.insert("_objc_msgSend".into(), ordinal);
        for name in names.iter().filter(|name| name.starts_with("_objc_msgSend$")) {
            found.insert(name.clone(), 0);
        }
    }
    if flags & 0x80 == 0 {
        let flat = i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_FLAT_LOOKUP);
        let mut imports: FxHashMap<_, _> = names
            .iter()
            .map(|name| (name.clone(), if weak_providers.contains_key(name) { -3 } else { flat }))
            .collect();
        // Policy checks want the weak definitions' providers, not -3.
        found.extend(weak_providers);
        if root.is_some() {
            imports.insert("_objc_msgSend".into(), flat);
            for name in names.iter().filter(|name| name.starts_with("_objc_msgSend$")) {
                imports.insert(name.clone(), 0);
            }
        }
        Ok(Resolution { imports, providers: found })
    } else {
        Ok(Resolution { imports: found, providers: weak_providers })
    }
}

/// The new entries' bytes by file offset, and the binds their GOT
/// entries need.
pub fn contents(slots: &[NewSlots], image: &bald_macho_incr_image::image::OutputImage) -> Result<Contents, String> {
    let (mut writes, mut fixups) = (Vec::new(), Vec::new());
    let got_offset = |got: u64| image.file_offset(got).ok_or("a GOT entry lies outside the file");
    for slot in slots {
        match slot {
            NewSlots::Objc { added, .. } => {
                let (code, pointers) = bald_macho_incr_objc::emit::contents(added, image)?;
                writes.extend(code);
                fixups.extend(pointers);
            }
            NewSlots::Import(import) => {
                let got = import.got.at;
                if let Some(stub) = import.stub {
                    let mut code = vec![0; image.arch.stub_size()];
                    bald_macho_core::write_stub(&mut code, image.arch, 0, stub, got);
                    writes.push((image.file_offset(stub).ok_or("a stub lies outside the file")?, code));
                }
                if !import.got.new {
                    continue;
                }
                writes.push((got_offset(got)?, vec![0; 8]));
                let (name, ordinal, weak) = (import.name.clone(), import.ordinal, import.weak);
                fixups.push((got, Fixup::Bind { name, addend: 0, ordinal, weak, auth: None }));
            }
            // An entry for a name this image defines holds its address.
            NewSlots::Local(local) => {
                if !local.got.new {
                    continue;
                }
                writes.push((got_offset(local.got.at)?, local.target.to_le_bytes().to_vec()));
                if local.rebased {
                    let target = local.target - image.base();
                    fixups.push((local.got.at, Fixup::Rebase { target, auth: None }));
                }
            }
        }
    }
    Ok((writes, fixups))
}

/// New slot kinds must agree with the selected library, including a TLVP
/// reference newly made to an import the image already reached through a GOT.
pub fn validate_types(
    context: &InputContext<'_>,
    image: &OutputImage,
    search: &DylibSearch<'_>,
    slots: &[NewSlots],
    state: &bald_macho_incr_state::StateView<'_>,
    new_imports: &FxHashMap<String, i64>,
    providers: &FxHashMap<String, i64>,
) -> Result<(), String> {
    if slots.is_empty() && new_imports.is_empty() {
        return Ok(());
    }
    let mut references: Vec<(&[u8], i64, bool)> = Vec::new();
    for slot in slots.iter().filter_map(NewSlots::import) {
        // An existing used import's slot kind was validated by this executable.
        // Reuse that proof rather than parsing its dylib again for a new stub/GOT.
        let previous =
            std::str::from_utf8(&slot.name).ok().and_then(|name| state.import_index(name)).and_then(|index| {
                let import = state.import_at(index);
                if import.tlv.is_some() {
                    Some(true)
                } else if import.got.is_some() || import.stub.is_some() || state.import_users(index) != 0 {
                    Some(false)
                } else {
                    None
                }
            });
        if let Some(previous) = previous {
            if previous != slot.tlv {
                return Err("new TLS relocation kind disagrees with the recorded import".into());
            }
        } else {
            references.push((slot.name.as_slice(), slot.ordinal, slot.tlv));
        }
    }
    for (name, &ordinal) in new_imports {
        if !references.iter().any(|(n, _, _)| *n == name.as_bytes()) {
            references.push((name.as_bytes(), ordinal, false));
        }
    }
    let needed: FxHashSet<&[u8]> = references.iter().map(|(n, _, _)| *n).collect();
    let mut libraries = FxHashMap::default();
    for (name, ordinal, tlv) in &references {
        let ordinal = std::str::from_utf8(name).ok().and_then(|name| providers.get(name)).unwrap_or(ordinal);
        let Some(install) =
            ordinal.checked_sub(1).and_then(|i| usize::try_from(i).ok()).and_then(|i| image.dylibs.get(i))
        else {
            continue;
        };
        if let std::collections::hash_map::Entry::Vacant(entry) = libraries.entry(*ordinal) {
            let library = exports(target(image), context, search, install, &needed)
                .ok_or_else(|| format!("{install} cannot be read"))?;
            entry.insert(library);
        }
        if libraries[ordinal].tlv.contains(*name) != *tlv {
            return Err(format!(
                "{}: TLS relocation kind disagrees with its dylib definition",
                String::from_utf8_lossy(name)
            ));
        }
    }
    Ok(())
}

fn target(image: &OutputImage) -> (bald_macho_core::Arch, i32) {
    (image.arch, i32::from_le_bytes(image.head[8..12].try_into().expect("validated Mach-O header")))
}

#[cfg(test)]
mod tests {
    use super::{Exports, select_provider};
    use rustc_hash::FxHashSet;

    fn exports(own: bool, reexported: bool, public: bool, weak: bool) -> Exports {
        let names = |present| {
            if present { FxHashSet::from_iter([b"_value".to_vec()]) } else { FxHashSet::default() }
        };
        Exports {
            own: names(own),
            reexported: names(reexported),
            public: names(public),
            weak: names(weak),
            tlv: names(false),
        }
    }

    #[test]
    fn private_reexport_preserves_its_dependency_lookup_position() {
        let earlier = exports(false, true, false, false);
        let later = exports(true, false, false, false);
        assert_eq!(select_provider(&[earlier, later], b"_value"), Ok((Some(0), false)));
    }

    #[test]
    fn strong_provider_replaces_weak_private_or_direct_exports() {
        for private in [false, true] {
            let earlier = exports(!private, private, false, true);
            let later = exports(private, !private, false, false);
            assert_eq!(select_provider(&[earlier, later], b"_value"), Ok((Some(1), false)));
        }
    }

    #[test]
    fn public_reexport_only_defers_when_it_can_affect_lookup() {
        assert_eq!(
            select_provider(&[exports(false, false, true, false), exports(true, false, false, false)], b"_value"),
            Err(())
        );
        assert_eq!(
            select_provider(&[exports(true, false, false, false), exports(false, false, true, false)], b"_value"),
            Ok((Some(0), false))
        );
    }
}
