//! What an executable's shared libraries may not reference: a definition
//! `--exclude-libs` or a hidden visibility keeps out of its `.dynsym`.

mod tls;

use anyhow::Result;
use bald_input_origin::archive_member_is_excluded;
use bald_input_types::{DsoId, FileRef};
use bald_layout_dyn_scan::ScanPrepareOptions;
use bald_layout_placement::{DROPPED, Placement};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::{FxHashMap, FxHashSet};

/// Run as GNU ld, a shared library's strong reference that no shared
/// library answers cannot bind to what --exclude-libs keeps out of an
/// executable's .dynsym: the link is refused (in lld's words; GNU ld
/// refuses it even under --allow-shlib-undefined) rather than leave the
/// loader to fail. Nor can it bind to a hidden or internal definition: GNU
/// ld refuses that whatever the options. Only a library the output depends
/// on counts: an --as-needed one the link drops takes its references with
/// it. `used_dsos` holds the --as-needed libraries kept. GNU ld counts a
/// library it loads for a kept one's DT_NEEDED too. Run as ld.lld, the
/// post-layout library check refuses both, as lld does. A definition
/// --gc-sections collected is no binding either: GNU ld keeps no hidden
/// or excluded definition alive for a shared library's reference, which
/// stays the library's to resolve.
pub fn check_excluded_references(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    opts: &ScanPrepareOptions<'_>,
    (used_dsos, placements): (&FxHashSet<DsoId>, &[&mut [Placement]]),
) -> Result<()> {
    let exclude_libs = opts.exclude_libs;
    let check_excluded = !opts.allow_shlib_undefined && !exclude_libs.is_empty();
    if opts.lld_exports {
        return Ok(());
    }
    let needed = opts.needed;
    let kept = bald_layout_dyn_common::kept_libraries(dsos, used_dsos, needed, false);
    tls::check(files, &kept, resolution, placements)?;
    if opts.shared {
        return Ok(());
    }
    if !needed.libraries.is_empty() {
        for &id in &resolution.undefined {
            let global = &resolution.globals[id.index()];
            if matches!(global.def, Definition::WeakUndef)
                && global.strong_ref().is_some()
                && !dsos.iter().any(|library| !library.indirect && library.definition(global.name()).is_some())
                && kept.iter().any(|library| library.definition(global.name()).is_some())
                && (!opts.gc_sections || live_reference(files, placements, resolution, id)?)
            {
                return Err(bald_error::resolution(format!(
                    "undefined reference to symbol `{}`: DSO missing from command line",
                    String::from_utf8_lossy(global.name())
                )));
            }
        }
    }
    let compatible = std::cell::OnceCell::new();
    let defined_by_library = |name: &[u8]| {
        kept.iter().any(|other| other.defs.contains_key(name))
            || compatible
                .get_or_init(|| {
                    kept.iter()
                        .flat_map(|dso| dso.defs.iter())
                        .filter(|(_, symbol)| symbol.first_version)
                        .map(|(&name, _)| name.split(|&byte| byte == b'@').next().unwrap_or(name))
                        .collect::<FxHashSet<_>>()
                })
                .contains(name)
    };
    let excluded = |obj: &&FileRef| {
        // ld.lld links returned above.
        archive_member_is_excluded(obj.name, obj.origin.archive_name_len(), exclude_libs, false)
    };
    for dso in &kept {
        for reference in &dso.refs {
            if reference.kind != bald_dynamic::DsoRefKind::Strong {
                continue;
            }
            let Some(gidx) = resolution.lookup_idx(reference.name) else {
                continue;
            };
            let g = &resolution.globals[gidx.index()];
            if collected(files, placements, g.def) {
                continue;
            }
            // GNU ld's "hidden symbol `cb' in main.o is referenced by DSO";
            // a reference asking for a version names another symbol, and
            // what --exclude-libs hides is the check below. A version
            // script's `local:` gives "local symbol" instead.
            if !reference.versioned
                && (matches!(g.visibility(), 1 | 2) || opts.version_script.is_some())
                && let Some(file) = bald_layout_dyn_common::definition_file(files, resolution, gidx)
                && let Some(kind) = if matches!(g.visibility(), 1 | 2) {
                    Some(bald_resolve_types::visibility_name(g.visibility()))
                } else {
                    version_local(opts, files, resolution, gidx).then_some("local")
                }
                && !excluded(&&file)
                && !opts.excluded_lto_symbols.contains(g.name())
                && !defined_by_library(reference.name)
            {
                anyhow::bail!(
                    "{kind} symbol `{}' in {} is referenced by DSO",
                    String::from_utf8_lossy(g.name()),
                    file.name
                );
            }
            if !check_excluded || defined_by_library(reference.name) {
                continue;
            }
            let definer = match g.def {
                // After LTO the defining file is the plugin's own object:
                // the names recorded at claim time carry the exclusion.
                Definition::Section(r) => Some(&files[r.file.index()])
                    .filter(|obj| excluded(obj) || opts.excluded_lto_symbols.contains(g.name())),
                // A COMMON is hidden if any excluded member declares it.
                Definition::Common { .. } => files.iter().enumerate().find_map(|(i, obj)| {
                    (excluded(&obj)
                        && (resolution.file_globals[i].iter())
                            .zip(&obj.symbols[obj.first_global..])
                            .any(|(&id, symbol)| id == gidx && symbol.is_common()))
                    .then_some(obj)
                }),
                Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => None,
            };
            if let Some(obj) = definer {
                anyhow::bail!(
                    "non-exported symbol '{}' in '{}' is referenced by DSO '{}'",
                    String::from_utf8_lossy(g.name()),
                    obj.name,
                    dso.name
                );
            }
        }
    }
    Ok(())
}

/// Only surviving references diagnose indirect providers when GC is active.
#[cold]
fn live_reference(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    resolution: &Resolution<'_>,
    target: bald_input_types::GlobalId,
) -> Result<bool> {
    for (file, object) in files.iter().enumerate() {
        for (section, placement) in placements[file].iter().enumerate() {
            if placement.out_sec == DROPPED {
                continue;
            }
            let relocations = object.relas_for(section)?;
            for index in 0..relocations.len() {
                let symbol = relocations.at(index).sym() as usize;
                if symbol >= object.first_global
                    && resolution.file_globals[file].get(symbol - object.first_global) == Some(&target)
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Whether the version script makes a default-visibility definition local.
/// A `.symver` default in its file exports another spelling of the name.
fn version_local(
    opts: &ScanPrepareOptions<'_>,
    files: &[FileRef],
    resolution: &Resolution,
    id: bald_input_types::GlobalId,
) -> bool {
    let name = resolution.globals[id.index()].name();
    opts.version_script.is_some_and(|script| script.classify(name).is_none())
        && !bald_layout_dyn_common::default_version_alias(files, resolution, id)
            .is_some_and(|alias| resolution.globals[alias.index()].visibility() == 0)
}

/// Whether `def` is in a section the link dropped (--gc-sections).
fn collected(files: &[FileRef], placements: &[&mut [Placement]], def: Definition) -> bool {
    let Definition::Section(reference) = def else {
        return false;
    };
    let file = &files[reference.file.index()];
    file.sym_real_section(reference.sym.index())
        .and_then(|section| placements.get(reference.file.index())?.get(section.index()))
        .is_some_and(|placement| placement.out_sec == DROPPED)
}

/// GNU ld's warning for each DT_NEEDED entry a kept library has that the
/// search did not find. GNU ld gives it once its inputs are loaded, before
/// any error the link reports, so it is given as soon as dynamic-library
/// selection (`used_dsos`) says which libraries are kept; `replay` keeps
/// each for a null or patch relink to repeat, as GNU ld warns every time.
pub fn warn_missing_needed(
    dsos: &[bald_dynamic::SharedObject],
    opts: &ScanPrepareOptions<'_>,
    used_dsos: &FxHashSet<DsoId>,
    diagnostics: Option<&bald_args_diagnostics::Diagnostics>,
    replay: Option<&bald_layout_dyn_common::needed::ReplayWarning<'_>>,
) {
    let Some(diagnostics) = diagnostics else {
        return;
    };
    if opts.lld_exports || opts.needed.line.is_empty() {
        return;
    }
    let kept_at = |index: usize| !dsos[index].as_needed || used_dsos.contains(&DsoId::from_usize_unchecked(index));
    let kept = bald_layout_dyn_common::needed::closure(dsos, kept_at, opts.needed);
    // A relink repeats only what this link showed: none under -w.
    let replay = replay.filter(|_| !diagnostics.silenced());
    let mut warnings = kept.missing_warnings();
    warnings.extend(version_conflicts(dsos, opts.needed, &kept));
    for (order, text) in warnings.iter().enumerate() {
        diagnostics.warn(format_args!("{text}"));
        if let Some(replay) = replay {
            replay(order, text);
        }
    }
}

/// Compare loaded SONAME families once, rather than searching all libraries
/// separately for each dependency. No dependency walk means no extra work.
fn version_conflicts(
    dsos: &[bald_dynamic::SharedObject<'_>],
    needed: &bald_layout_dyn_common::needed::NeededLibraries<'_>,
    kept: &bald_layout_dyn_common::needed::Kept<'_>,
) -> Vec<String> {
    let libraries = kept.libraries(dsos, needed);
    let family = |name: &[u8]| name.windows(4).position(|part| part == b".so.").map(|at| at + 4);
    let mut versions: FxHashMap<&[u8], FxHashSet<&[u8]>> = FxHashMap::default();
    for library in &libraries {
        let name = library.soname.as_slice();
        if let Some(end) = family(name) {
            versions.entry(&name[..end]).or_default().insert(name);
        }
    }
    if versions.is_empty() {
        return Vec::new();
    }
    // Conflicts belong to an actual successful DT_NEEDED search, not to
    // explicit command-line inputs or failed searches. Follow the same
    // first-name encounter rule as the needed-library closure.
    let direct: FxHashSet<&[u8]> = dsos
        .iter()
        .filter(|library| !library.indirect)
        .flat_map(|library| [library.soname.as_slice(), library.name.as_bytes()])
        .collect();
    let line = dsos
        .iter()
        .zip(&kept.line)
        .filter(|(_, keep)| **keep)
        .map(|(library, _)| (library, needed.line.get(&library.name).map_or(&[][..], Vec::as_slice)));
    let loaded = needed
        .libraries
        .iter()
        .zip(&kept.loaded)
        .zip(&needed.loaded)
        .filter(|((_, keep), _)| **keep)
        .map(|((library, _), found)| (library, found.as_slice()));
    let mut seen = FxHashSet::default();
    let mut warnings = Vec::new();
    for (library, found) in line.chain(loaded) {
        for (&name, result) in library.needed.iter().zip(found) {
            if !seen.insert(name)
                || direct.contains(name)
                || !matches!(result, bald_layout_dyn_common::needed::Found::Loaded(index)
                    if kept.loaded.get(*index) == Some(&true))
            {
                continue;
            }
            if let Some(end) = family(name)
                && let Some(others) = versions.get(&name[..end])
            {
                let mut others: Vec<_> = others.iter().copied().filter(|&other| other != name).collect();
                others.sort_unstable();
                for other in others {
                    warnings.push(format!(
                        "{}, needed by {}, may conflict with {}",
                        String::from_utf8_lossy(name),
                        library.name,
                        String::from_utf8_lossy(other)
                    ));
                }
            }
        }
    }
    warnings
}
