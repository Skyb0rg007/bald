//! Whole archives, lazy objects and optional symbol roots.
use anyhow::{Context, Result};
use bald_coff_archive as coff_archive;
use bstr::BString;
use std::path::PathBuf;

/// How a command-line input takes part in the link.
#[derive(Clone, Copy, Default)]
pub struct InputMode {
    pub(crate) binary: bool,
    pub(crate) group: u32,
    /// `/WHOLEARCHIVE`: every member of the library is linked.
    pub whole: bool,
    /// `/START-LIB`: extract this object lazily.
    pub(crate) lazy: bool,
}

/// Deduplicate objects; an eager occurrence promotes an earlier lazy one.
pub fn deduplicate_objects(
    paths: &mut Vec<PathBuf>,
    data: &mut Vec<&[u8]>,
    modes: &mut Vec<InputMode>,
    duplicates: &[(usize, usize)],
) -> rustc_hash::FxHashMap<usize, usize> {
    let aliases = bald_pe_input_policy::identity_aliases(paths, data);
    let extra = aliases.duplicates;
    if duplicates.is_empty() && extra.is_empty() {
        return aliases.contents;
    }
    let mut keep = vec![true; paths.len()];
    for &(first, again) in duplicates.iter().chain(&extra) {
        {
            modes[first].whole |= modes[again].whole;
            keep[again] = false;
            modes[first].lazy &= modes[again].lazy;
        }
    }
    let mut at = 0;
    paths.retain(|_| {
        let yes = keep[at];
        at += 1;
        yes
    });
    at = 0;
    data.retain(|_| {
        let yes = keep[at];
        at += 1;
        yes
    });
    at = 0;
    modes.retain(|_| {
        let yes = keep[at];
        at += 1;
        yes
    });
    aliases.contents
}

/// Expand whole archives into eager `archive(member)` inputs and short imports.
/// Keep the archive for stable member identity.
pub fn expand_whole_archives<'a>(
    paths: &mut Vec<PathBuf>,
    datas: &mut Vec<&'a [u8]>,
    modes: Vec<InputMode>,
    origins: &mut rustc_hash::FxHashMap<PathBuf, u32>,
    groups: &mut rustc_hash::FxHashMap<usize, u32>,
    mut load_thin: impl FnMut(&std::path::Path) -> Result<&'a [u8]>,
) -> Result<(Vec<bool>, Vec<coff_archive::ShortImport>)> {
    let mut out_paths = Vec::with_capacity(paths.len());
    let mut out_datas = Vec::with_capacity(datas.len());
    let mut lazy = Vec::with_capacity(paths.len());
    let mut whole_imports = Vec::new();
    for ((path, data), mode) in paths.drain(..).zip(datas.drain(..)).zip(modes) {
        if mode.whole && coff_archive::is_archive(data) {
            let archive = coff_archive::Archive::parse(data)
                .with_context(|| format!("cannot read archive {}", path.display()))?;
            let imports = archive.members.iter().any(|(_, member)| matches!(member, coff_archive::Member::Import(_)));
            for ((offset, member), name) in archive.members.iter().zip(&archive.names) {
                let bytes = match member {
                    // An import library's import descriptor and terminators:
                    // the link writes its own import directory.
                    coff_archive::Member::Coff(bytes) if imports && import_helper(bytes) => {
                        continue;
                    }
                    coff_archive::Member::Coff(bytes) => *bytes,
                    coff_archive::Member::Thin(name) => {
                        load_thin(&path.parent().unwrap_or_else(|| std::path::Path::new(".")).join(name))?
                    }
                    coff_archive::Member::Import(import) => {
                        let mut import = coff_archive::parse_short_import(import)?;
                        import.library = bald_input_file_name::of_path(&path).into_owned();
                        import.member = (out_paths.len(), *offset);
                        whole_imports.push(import);
                        continue;
                    }
                    coff_archive::Member::Meta => continue,
                };
                let mut member_path = path.as_os_str().to_owned();
                member_path.push("(");
                member_path.push(bald_input_file_name::path(name).as_os_str());
                member_path.push(")");
                let member_path = PathBuf::from(member_path);
                if mode.group != 0 {
                    groups.insert(out_paths.len(), mode.group);
                }
                origins.insert(member_path.clone(), u32::try_from(bald_input_file_name::of_path(&path).len())?);
                out_paths.push(member_path);
                out_datas.push(bytes);
                lazy.push(mode.lazy);
            }
        }
        if mode.group != 0 {
            groups.insert(out_paths.len(), mode.group);
        }
        out_paths.push(path);
        out_datas.push(data);
        lazy.push(mode.lazy);
    }
    *paths = out_paths;
    *datas = out_datas;
    Ok((lazy, whole_imports))
}

/// Diagnose duplicate eagerly loaded short-import definitions. /FORCE keeps
/// the first and reports the duplicates even if their chunks are collected.
pub fn unique_whole_imports(
    imports: &mut Vec<coff_archive::ShortImport>,
    (allow, warn): (bool, bool),
    warnings: &mut Vec<String>,
) -> Result<()> {
    let mut names = rustc_hash::FxHashSet::default();
    let mut duplicate = None;
    imports.retain(|import| {
        let slot = BString::from(bstr::concat([b"__imp_".as_slice(), import.name.as_slice()]));
        let public = import.import_type != coff_archive::IMPORT_TYPE_DATA;
        let fresh = (!public || !names.contains(&import.name)) && !names.contains(&slot);
        if fresh {
            if public {
                names.insert(import.name.clone());
            }
            names.insert(slot);
        }
        if !fresh {
            let message = format!("duplicate import symbol `{}` in {}", import.name, import.library);
            if warn {
                warnings.push(message);
            } else if !allow {
                duplicate.get_or_insert(message);
            }
        }
        fresh
    });
    if let Some(message) = duplicate {
        anyhow::bail!(message);
    }
    Ok(())
}

/// Whether a member defines only an import library's helper names: its
/// `__IMPORT_DESCRIPTOR_<dll>`, `__NULL_IMPORT_DESCRIPTOR` or
/// `<dll>_NULL_THUNK_DATA`. The descriptor refers to the `.idata$4` and
/// `.idata$5` tables by section symbols nothing defines.
fn import_helper(bytes: &[u8]) -> bool {
    let Ok(object) = bald_coff::CoffObject::parse("", bytes) else {
        return false;
    };
    let mut defined = object
        .symbols
        .iter()
        .filter(|s| s.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL && s.section_number > 0)
        .map(|s| object.symbol_name(s))
        .peekable();
    defined.peek().is_some()
        && defined.all(|name| {
            name.starts_with(b"__IMPORT_DESCRIPTOR_")
                || name == b"__NULL_IMPORT_DESCRIPTOR"
                || name.ends_with(b"_NULL_THUNK_DATA")
        })
}

/// `/INCLUDEOPTIONAL` names that some library defines, and the names of
/// library members and eager objects `/INCLUDEGLOB` matches: the roots
/// lld-link adds for them, as `/INCLUDE` directives.
pub fn optional_includes(optional: &[&[u8]], globs: &[String], datas: &[&[u8]]) -> Result<Vec<Vec<u8>>> {
    if optional.is_empty() && globs.is_empty() {
        return Ok(Vec::new());
    }
    let patterns: Vec<_> = globs.iter().map(|glob| bald_symbol_pattern::Pattern::parse(glob)).collect();
    let mut library = rustc_hash::FxHashSet::default();
    let mut matched = Vec::new();
    let mut seen = rustc_hash::FxHashSet::default();
    let mut consider = |name: &[u8], matched: &mut Vec<Vec<u8>>| {
        if patterns.iter().any(|pattern| pattern.matches(name)) && seen.insert(name.to_vec()) {
            matched.push(name.to_vec());
        }
    };
    for data in datas {
        if coff_archive::is_archive(data) {
            for (name, _) in coff_archive::Archive::parse(data)?.index {
                library.insert(name.to_vec());
                consider(name, &mut matched);
            }
        } else if !patterns.is_empty()
            && bald_coff::is_coff(data)
            && let Ok(object) = bald_coff::CoffObject::parse("", data)
        {
            for symbol in &object.symbols {
                if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL && symbol.section_number != 0 {
                    consider(object.symbol_name(symbol), &mut matched);
                }
            }
        }
    }
    let mut includes: Vec<Vec<u8>> =
        optional.iter().copied().filter(|name| library.contains(*name)).map(<[u8]>::to_vec).collect();
    includes.extend(matched);
    Ok(includes)
}

/// Optional requests that selected a definition become strong GC roots.
/// Requests already satisfied before optional extraction remain optional.
/// Missing requests must never become unresolved strong references.
pub fn retain_optional_definitions<'a, 'root>(
    context: &bald_input_load::InputContext<'a>,
    objects: &mut Vec<bald_coff::CoffObject<'a>>,
    imports: &[coff_archive::ShortImport],
    optional: impl IntoIterator<Item = &'root Vec<u8>> + Copy,
) -> Result<()> {
    if optional.into_iter().next().is_none() {
        return Ok(());
    }
    let imported: rustc_hash::FxHashSet<Vec<u8>> = imports
        .iter()
        .flat_map(|import| {
            [
                Some([b"__imp_".as_slice(), import.name.as_slice()].concat()),
                (import.import_type == coff_archive::IMPORT_TYPE_CODE).then(|| import.name.to_vec()),
            ]
            .into_iter()
            .flatten()
        })
        .collect();
    // Imports already provide their GC roots without visiting native symbols.
    let requested: rustc_hash::FxHashSet<&[u8]> =
        optional.into_iter().map(Vec::as_slice).filter(|name| !imported.contains(*name)).collect();
    let native: rustc_hash::FxHashSet<&[u8]> = if requested.is_empty() {
        Default::default()
    } else {
        objects
            .iter()
            .flat_map(|object| {
                let requested = &requested;
                object.symbols.iter().filter_map(move |symbol| {
                    (symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                        && (symbol.section_number != 0 || symbol.value != 0))
                        .then(|| object.symbol_name(symbol))
                        .filter(|name| requested.contains(*name))
                })
            })
            .collect()
    };
    let directives: Vec<_> = optional
        .into_iter()
        .filter(|name| imported.contains(name.as_slice()) || native.contains(name.as_slice()))
        .map(|name| [b"/include:".as_slice(), name.as_slice()].concat())
        .collect();
    if !directives.is_empty() {
        let machine = objects
            .first()
            .map(|object| object.header.machine)
            .or_else(|| imports.first().map(|i| i.machine))
            .expect("an optional root definition has an input machine");
        let bytes = bald_pe_driver_directives::object_bytes(machine, directives.iter().map(Vec::as_slice))?;
        let bytes = context.storage().retain(bytes).as_slice();
        // A leading command-line object remains outside PDB compilands.
        objects.insert(0, bald_coff::CoffObject::parse("<command line>", bytes)?);
    }
    Ok(())
}

/// `bald_input_probe::is_file` for a link's inputs, with every named file
/// input probed up front in parallel: lld-link checks each before searching
/// the library paths (Chromium: 20k probes, 270 ms one by one on Windows).
/// An absent path is probed again when asked, which records its miss.
pub fn file_probe<'i, 'arg, 'c>(
    inputs: &'i [bald_args_common::Input<'arg>],
    prefetch: bool,
    cache: bald_input_cache_state::CacheRecorder<'c>,
) -> impl Fn(&std::path::Path) -> bool {
    use bald_args_common::InputKind;
    use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};
    let present: rustc_hash::FxHashSet<&std::path::Path> = (inputs.par_iter())
        .filter(|_| prefetch)
        .filter_map(|input| match &input.kind {
            InputKind::File(path) => Some(std::path::Path::new(path.as_ref())),
            InputKind::ScriptFile(file) => Some(file.path.as_path()),
            InputKind::NativeFile(path) => Some(path.as_path()),
            InputKind::Lib(_) | InputKind::Framework(_) => None,
        })
        .filter(|path| path.is_file())
        .collect();
    move |path| present.contains(path) || bald_input_probe::is_file(cache, path)
}

pub fn mode(input: &bald_args_common::Input<'_>, whole_all: bool) -> InputMode {
    InputMode { binary: input.binary, group: input.group, whole: input.whole_archive || whole_all, lazy: input.lazy }
}

/// Native inputs selected before codegen, its output, then members generated references loaded.
pub fn order_lto_objects<T: Clone>(objects: &mut Vec<T>, kind: impl Fn(&T) -> u8) {
    let mut generated = Vec::new();
    let mut after = Vec::new();
    objects.retain(|object| match kind(object) {
        1 => {
            generated.push(object.clone());
            false
        }
        2 => {
            after.push(object.clone());
            false
        }
        _ => true,
    });
    objects.extend(generated);
    objects.extend(after);
}
