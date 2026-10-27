//! Command-line input forms lld-link adds to plain files: `/WHOLEARCHIVE`
//! libraries, `/START-LIB` lazy objects, and the `/INCLUDEOPTIONAL` and
//! `/INCLUDEGLOB` roots.
use anyhow::{Context, Result};
use bald_coff_archive as coff_archive;
use bstr::BString;
use std::path::PathBuf;

/// How a command-line input takes part in the link.
#[derive(Clone, Copy, Default)]
pub struct InputMode {
    /// `/WHOLEARCHIVE`: every member of the library is linked.
    pub whole: bool,
    /// Between `/START-LIB` and `/END-LIB`: an object linked only when it
    /// defines something the link needs, like an archive member.
    pub lazy: bool,
}

/// lld-link ignores repeated object paths. A later eager occurrence also
/// promotes an earlier lazy one; repeated archives retain their own policy.
pub fn deduplicate_objects(
    paths: &mut Vec<PathBuf>,
    data: &mut Vec<&[u8]>,
    modes: &mut Vec<InputMode>,
    duplicates: &[(usize, usize)],
) {
    if duplicates.is_empty() {
        return;
    }
    let mut keep = vec![true; paths.len()];
    for &(first, again) in duplicates {
        if bald_coff::is_coff(data[again]) {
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
}

/// Replace each whole archive's members by eager inputs, named
/// `archive(member)`, ahead of the archive itself. The archive stays, so its
/// import metadata can retain its original member identity. Short imports are
/// returned separately as eager symbol providers, before reachability runs.
pub fn expand_whole_archives<'a>(
    paths: &mut Vec<PathBuf>,
    datas: &mut Vec<&'a [u8]>,
    modes: Vec<InputMode>,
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
            let imports = archive
                .members
                .iter()
                .any(|(_, member)| matches!(member, coff_archive::Member::Import(_)));
            for ((offset, member), name) in archive.members.iter().zip(&archive.names) {
                let bytes = match member {
                    // An import library's import descriptor and terminators:
                    // the link writes its own import directory.
                    coff_archive::Member::Coff(bytes) if imports && import_helper(bytes) => {
                        continue;
                    }
                    coff_archive::Member::Coff(bytes) => *bytes,
                    coff_archive::Member::Thin(name) => load_thin(
                        &path
                            .parent()
                            .unwrap_or_else(|| std::path::Path::new("."))
                            .join(name),
                    )?,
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
                out_paths.push(PathBuf::from(member_path));
                out_datas.push(bytes);
                lazy.push(mode.lazy);
            }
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
            let message = format!(
                "duplicate import symbol `{}` in {}",
                import.name, import.library
            );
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
        .filter(|s| {
            s.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL && s.section_number > 0
        })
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
pub fn optional_includes(
    optional: &[&[u8]],
    globs: &[String],
    datas: &[&[u8]],
) -> Result<Vec<Vec<u8>>> {
    if optional.is_empty() && globs.is_empty() {
        return Ok(Vec::new());
    }
    let patterns: Vec<_> = globs
        .iter()
        .map(|glob| bald_symbol_pattern::Pattern::parse(glob))
        .collect();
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
                if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                    && symbol.section_number != 0
                {
                    consider(object.symbol_name(symbol), &mut matched);
                }
            }
        }
    }
    let mut includes: Vec<Vec<u8>> = optional
        .iter()
        .copied()
        .filter(|name| library.contains(*name))
        .map(<[u8]>::to_vec)
        .collect();
    includes.extend(matched);
    Ok(includes)
}

/// Whether `main`, `wmain`, `WinMain` and `wWinMain` are defined, eagerly or
/// by a library's index. Eager definitions never change during default-library
/// discovery, so they are found once.
pub fn main_definitions(
    eager: &mut Option<[bool; 4]>,
    cache: &bald_pe_extract_types::ExtractionCache<'_>,
    i386: bool,
) -> [bool; 4] {
    const PLAIN: [&[u8]; 4] = [b"main", b"wmain", b"WinMain", b"wWinMain"];
    // i386's cdecl and stdcall spellings.
    const I386: [&[u8]; 4] = [b"_main", b"_wmain", b"_WinMain@16", b"_wWinMain@16"];
    let names = if i386 { I386 } else { PLAIN };
    let matches = |symbol: &[u8], index: usize| {
        symbol == names[index]
            || i386 && index >= 2 && symbol == &names[index][..names[index].len() - 3]
    };
    let eager = eager.get_or_insert_with(|| {
        std::array::from_fn(|index| {
            cache.object_slots.iter().any(|&slot| {
                let object = &cache.objects[&(slot, u64::MAX)];
                object.symbols.iter().any(|symbol| {
                    symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                        && symbol.section_number > 0
                        && matches(object.symbol_name(symbol), index)
                })
            })
        })
    });
    let mut found = *eager;
    for (index, found) in found.iter_mut().enumerate() {
        *found = *found
            || [
                Some(names[index]),
                (i386 && index >= 2).then(|| &names[index][..names[index].len() - 3]),
            ]
            .into_iter()
            .flatten()
            .any(|name| {
                cache
                    .names
                    .lookup(name)
                    .is_some_and(|id| cache.definers.get(id).is_some_and(Option::is_some))
            });
    }
    found
}
