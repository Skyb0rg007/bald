//! Defined-name checks and duplicate-assignment warnings for version scripts.
use bald_input_types::FileRef;
use bald_resolve_types::{Definition, Resolution};
use bstr::{BStr, ByteSlice};
fn label(name: Option<&BStr>) -> &BStr {
    name.unwrap_or_else(|| b"<global>".as_bstr())
}
use bald_version_script::{ExportVersion, VersionNode, VersionScript};
use rustc_hash::{FxHashMap, FxHashSet};

fn defined(definition: Definition) -> bool {
    !matches!(definition, Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { .. })
}
fn missing(name: &[u8]) -> anyhow::Error {
    bald_error::invalid_invocation(format!(
        "version script assigns version to undefined symbol `{}` (--no-undefined-version)",
        String::from_utf8_lossy(name)
    ))
}

fn anonymous_warning(diagnostics: Option<&bald_args_diagnostics::Diagnostics>, name: &[u8]) {
    if let Some(diagnostics) = diagnostics {
        diagnostics.warn(format_args!(
            "attempt to reassign symbol '{}' of VER_NDX_LOCAL to VER_NDX_GLOBAL",
            String::from_utf8_lossy(name)
        ));
    }
}

/// Does an ld.lld `local:` name with no plain definition find a versioned
/// one? LLD looks for `name@NODE`, and for `name@@VER` under `name`.
fn versioned_local(script: &VersionScript, node: &VersionNode, name: &[u8], has: &dyn Fn(&[u8]) -> bool) -> bool {
    let named = |n: &VersionNode, at: &[u8]| n.name().is_some_and(|v| has(&[name, at, v.as_ref()].concat()));
    named(node, b"@") || script.nodes.iter().any(|n| named(n, b"@@"))
}

/// `name` before its first `@@`, if it has one.
fn default_version_base(name: &[u8]) -> Option<&[u8]> {
    let mut from = 0;
    while let Some(at) = bald_byte_search::find(b'@', &name[from..]) {
        let at = from + at;
        if name.get(at + 1) == Some(&b'@') {
            return Some(&name[..at]);
        }
        from = at + 1;
    }
    None
}

pub fn check(
    script: &VersionScript,
    resolution: &Resolution<'_>,
    files: &[FileRef<'_>],
    strict: bool,
    explicitly_versioned: &FxHashMap<bald_input_types::GlobalId, (Vec<u8>, bool)>,
    diagnostics: Option<&bald_args_diagnostics::Diagnostics>,
) -> anyhow::Result<()> {
    // Few names are ever looked up, so the lazy definitions (and their
    // unversioned bases) are only indexed, in parallel, on the first lookup.
    let lazy = std::cell::OnceCell::new();
    let lazy_contains = |name: &[u8]| {
        use rayon::prelude::*;
        use std::hash::BuildHasher as _;
        let hash = |name: &[u8]| rustc_hash::FxBuildHasher.hash_one(name);
        // Sorted by hash, not by bytes: integer comparisons sort millions of
        // names cheaply, and a lookup compares bytes only on a hash match.
        let index: &Vec<(u64, &[u8])> = lazy.get_or_init(|| {
            let mut names: Vec<(u64, &[u8])> = (resolution.lazy_definitions.par_iter())
                .flat_map_iter(|&name| std::iter::once(name).chain(default_version_base(name)))
                .map(|name| (hash(name), name))
                .collect();
            names.par_sort_unstable_by_key(|&(hash, _)| hash);
            names
        });
        let wanted = hash(name);
        let start = index.partition_point(|&(hash, _)| hash < wanted);
        index[start..].iter().take_while(|&&(hash, _)| hash == wanted).any(|&(_, candidate)| candidate == name)
    };
    let has =
        |name: &[u8]| resolution.lookup(name).is_some_and(|g| defined(g.def)) || (script.lld && lazy_contains(name));
    // A plain reference can have its own global ID. Its winning versioned
    // spelling, including hidden definitions, owns the version-script policy.
    let explicit = |id: bald_input_types::GlobalId, name: &[u8]| {
        if explicitly_versioned.contains_key(&id) {
            return true;
        }
        if !script.lld {
            return false;
        }
        let global = &resolution.globals[id.index()];
        let canonical = if global.version_alias {
            bald_layout_dyn_common::export_versions::exported_spelling(files, resolution, id)
        } else {
            id
        };
        if canonical != id && explicitly_versioned.contains_key(&canonical) {
            return true;
        }
        let target = &resolution.globals[canonical.index()];
        target.name != name && target.name.contains(&b'@') && matches!(target.def, Definition::Section(_))
    };
    let plain = |name: &[u8]| {
        resolution.lookup_idx(name).is_some_and(|id| defined(resolution.globals[id.index()].def) && !explicit(id, name))
            || (script.lld && lazy_contains(name))
    };
    if !strict && !script.lld {
        return Ok(());
    }
    // Duplicate exact assignments retain the first node in LLD, even with
    // --no-undefined-version. GNU requires a definition of each version.
    for (name, version, assigned) in script.exact_globals() {
        if script.lld && resolution.lookup_idx(name).is_some_and(|id| explicit(id, name)) {
            continue;
        }
        if script.lld && version.is_none() && plain(name) && script.classify(name).is_none() {
            anonymous_warning(diagnostics, name);
            continue;
        }
        if script.lld && !assigned && plain(name) {
            if let Some(diagnostics) = diagnostics {
                diagnostics.warn(format_args!(
                    "attempt to reassign symbol '{}' of version '{}' to version '{}'",
                    String::from_utf8_lossy(name),
                    label(script.first_exact_version(name)),
                    label(version)
                ));
            }
            continue;
        }
        let versioned =
            |separator: &[u8]| version.is_some_and(|version| has(&[name, separator, version.as_ref()].concat()));
        if strict
            && !(assigned && (if script.lld { has(name) } else { plain(name) }))
            && !versioned(b"@")
            && !versioned(b"@@")
        {
            return Err(missing(name));
        }
    }
    // Exact C++ checks index definitions once, rather than rescanning all
    // globals for every pattern. Raw-only scripts allocate no such index.
    let cpp = script.nodes.iter().any(|node| {
        node.patterns(true, false).iter().chain(node.patterns(true, true)).any(|p| p.exact_name().is_some())
    });
    // Both tables are only asked about exact pattern names, so they keep
    // just those: globals demangle in parallel and other names are dropped.
    let exact: FxHashSet<&[u8]> = (script.nodes.iter())
        .flat_map(|node| node.patterns(true, false).iter().chain(node.patterns(true, true)))
        .filter_map(|pattern| pattern.exact_name())
        .collect();
    let mut all_cpp: FxHashSet<&[u8]> = FxHashSet::default();
    let mut assigned_cpp: Vec<FxHashSet<&[u8]>> =
        (0..if cpp { script.nodes.len() } else { 0 }).map(|_| FxHashSet::default()).collect();
    if cpp {
        use rayon::prelude::*;
        let versions: FxHashMap<_, _> =
            script.nodes.iter().enumerate().filter_map(|(i, n)| n.name().map(|name| (name.as_ref(), i))).collect();
        let found: Vec<(&[u8], Option<usize>)> = (resolution.globals.par_iter().enumerate())
            .filter(|(_, g)| defined(g.def))
            .filter_map(|(index, global)| {
                let at = global.name.iter().position(|&b| b == b'@');
                let base = at.map_or(global.name, |at| &global.name[..at]);
                // Undefined-version checks use the same frontend identity as
                // export selection, including explicit .symver definitions.
                let demangled = if script.lld { bald_demangle::llvm(base) } else { bald_demangle::gnu(base) };
                let name = *exact.get(demangled.as_ref().map_or(base, |name| name.as_bytes()))?;
                let node = if let Some(at) = at {
                    let version = &global.name[at..];
                    let start = version.iter().position(|&b| b != b'@').unwrap_or(version.len());
                    versions.get(&version[start..]).copied()
                } else {
                    match script.classify_global(&resolution.globals, index, global.name, true) {
                        Some(ExportVersion::Node(node)) => Some(node),
                        Some(ExportVersion::Base) if script.nodes[0].name.is_none() => Some(0),
                        _ => None,
                    }
                };
                Some((name, node))
            })
            .collect();
        for (name, node) in found {
            if let Some(node) = node {
                assigned_cpp[node].insert(name);
            }
            all_cpp.insert(name);
        }
    }
    if cpp && script.lld {
        for &name in &resolution.lazy_definitions {
            let demangled = bald_demangle::llvm(name);
            let Some(&demangled) = exact.get(demangled.as_ref().map_or(name, |name| name.as_bytes())) else {
                continue;
            };
            all_cpp.insert(demangled);
            for (index, node) in script.nodes.iter().enumerate() {
                if node.patterns(true, false).iter().any(|pattern| pattern.exact_name() == Some(demangled)) {
                    assigned_cpp[index].insert(demangled);
                }
            }
        }
    }
    let mut first_cpp = FxHashMap::default();
    for (index, node) in script.nodes.iter().enumerate() {
        for pattern in node.patterns(true, false) {
            let Some(name) = pattern.exact_name() else {
                continue;
            };
            let first = *first_cpp.entry(name).or_insert(index);
            if script.lld && node.name().is_none() && all_cpp.contains(name) && !assigned_cpp[index].contains(name) {
                anonymous_warning(diagnostics, name);
                continue;
            }
            if script.lld && first != index && all_cpp.contains(name) {
                if let Some(diagnostics) = diagnostics {
                    diagnostics.warn(format_args!(
                        "attempt to reassign symbol '{}' of version '{}' to version '{}'",
                        String::from_utf8_lossy(name),
                        label(script.nodes[first].name()),
                        label(node.name())
                    ));
                }
                continue;
            }
            if strict && !assigned_cpp[index].contains(name) {
                if script.lld && all_cpp.contains(name) {
                    if let Some(diagnostics) = diagnostics {
                        diagnostics.warn(format_args!(
                            "attempt to reassign symbol '{}' to version '{}'",
                            String::from_utf8_lossy(name),
                            label(node.name())
                        ));
                    }
                    continue;
                }
                return Err(missing(name));
            }
        }
        if script.lld {
            for pattern in node.patterns(false, true) {
                let Some(name) = pattern.exact_name() else {
                    continue;
                };
                // LLD assigns exact names in node order, warning about the
                // later of a `global:` and a `local:` naming one symbol.
                if let Some(global) = script.exact_global_node(name)
                    && node.name().is_some()
                    && script.exact_local_node(name) == Some(index)
                    && plain(name)
                    && let Some(diagnostics) = diagnostics
                {
                    let version = label(script.nodes[global].name());
                    let version = format!("version '{version}'");
                    let (from, to) = if global <= index {
                        (version.as_str(), "VER_NDX_LOCAL")
                    } else {
                        ("VER_NDX_LOCAL", version.as_str())
                    };
                    diagnostics.warn(format_args!(
                        "attempt to reassign symbol '{}' of {from} to {to}",
                        String::from_utf8_lossy(name)
                    ));
                }
                if strict && !has(name) && !versioned_local(script, node, name, &has) {
                    return Err(missing(name));
                }
            }
        }
        if script.lld && strict {
            for pattern in node.patterns(true, true) {
                if let Some(name) = pattern.exact_name()
                    && !all_cpp.contains(name)
                {
                    return Err(missing(name));
                }
            }
        }
    }
    Ok(())
}
