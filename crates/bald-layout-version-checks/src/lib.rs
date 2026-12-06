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
/// `--no-undefined-version`'s report: lld names the version (`global` for
/// an anonymous node, `local` for a `local:` name); GNU ld 2.44 prints
/// "%s: undefined version: %s".
fn missing(name: &[u8], version: Option<&BStr>, lld: bool) -> String {
    let name = String::from_utf8_lossy(name);
    if lld {
        let version = version.map_or("global".into(), |version| version.to_str_lossy());
        format!("version script assignment of '{version}' to symbol '{name}' failed: symbol not defined")
    } else {
        format!("{name}: undefined version: {}", version.map_or("".into(), |version| version.to_str_lossy()))
    }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum LazyDefinition {
    Absent,
    Plain,
    Versioned,
}
impl LazyDefinition {
    fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Absent,
            1 => Self::Plain,
            _ => Self::Versioned,
        }
    }
}
mod expected;
/// Each expected name's lazy definition, as a [`LazyDefinition`] code.
use expected::Expected;

/// `lazy_definition` for every name in `expected` at once: a definition of
/// the name itself (versioned when it holds `@`), or a `name@@VER` alias.
/// Only `defaults`, the lazy definitions that may spell `@@`, are searched
/// for aliases. Versioned wins over Plain, so the order of the scan does not
/// matter.
fn expected_definitions((lazy, defaults): (&[&[u8]], &[&[u8]]), expected: &Expected<'_>) {
    use rayon::prelude::*;
    use std::sync::atomic::Ordering;
    let longest = expected.keys().map(|name| name.len()).max().unwrap_or(0);
    let mut lengths = vec![false; longest + 1];
    for name in expected.keys() {
        lengths[name.len()] = true;
    }
    let note = |name: &[u8], kind: LazyDefinition| {
        // Lengths reject nearly every candidate before it is hashed.
        if lengths.get(name.len()) == Some(&true)
            && let Some(slot) = expected.get(name)
        {
            slot.fetch_max(kind as u8, Ordering::Relaxed);
        }
    };
    lazy.par_iter().with_min_len(1024).for_each(|&candidate| {
        let kind = if candidate.contains(&b'@') { LazyDefinition::Versioned } else { LazyDefinition::Plain };
        note(candidate, kind);
    });
    defaults.par_iter().with_min_len(1024).for_each(|&candidate| {
        if let Some(base) = default_version_base(candidate) {
            note(base, LazyDefinition::Versioned);
        }
    });
}

fn lazy_definition(index: &[(u64, &[u8])], name: &[u8], hash: u64) -> LazyDefinition {
    let start = index.partition_point(|&(key, _)| key < hash);
    let mut found = LazyDefinition::Absent;
    for &(_, candidate) in index[start..].iter().take_while(|&&(key, _)| key == hash) {
        if candidate == name {
            if candidate.contains(&b'@') {
                return LazyDefinition::Versioned;
            }
            found = LazyDefinition::Plain;
        } else if default_version_base(candidate) == Some(name) {
            // An explicit default alias owns its stem even when another lazy
            // member also supplies a plain definition, as in LLD's symbol table.
            return LazyDefinition::Versioned;
        }
    }
    found
}

/// lld warns, once, about a `*` both global and local, or global in two
/// nodes, walking the nodes last first.
fn asterisks(script: &VersionScript, diagnostics: &bald_args_diagnostics::Diagnostics) {
    let star = |node: &VersionNode, local: bool| {
        [false, true]
            .iter()
            .any(|&cpp| node.patterns(cpp, local).iter().any(|p| matches!(p, bald_symbol_pattern::Pattern::Any)))
    };
    let (mut global, mut local) = (false, false);
    for node in script.nodes.iter().rev() {
        for is_local in [false, true] {
            if !star(node, is_local) {
                continue;
            }
            let message = if is_local && global || !is_local && local {
                "wildcard pattern '*' is used for both 'local' and 'global' scopes in version script"
            } else if !is_local && global {
                "wildcard pattern '*' is used for multiple version definitions in version script"
            } else {
                (local, global) = (is_local, !is_local);
                continue;
            };
            diagnostics.warn(format_args!("{message}"));
            return;
        }
    }
}

/// A shared library's explicitly versioned definitions must name versions
/// the script declares. lld reports every such symbol; GNU ld stops at the first.
pub fn undeclared(
    script: Option<&VersionScript>,
    resolution: &Resolution<'_>,
    files: &[FileRef<'_>],
    explicitly_versioned: &FxHashMap<bald_input_types::GlobalId, (Vec<u8>, bool)>,
    lld: bool,
) -> anyhow::Result<()> {
    let declared = |version: &[u8]| {
        version.is_empty()
            || script.is_some_and(|script| {
                script.nodes.iter().enumerate().any(|(index, node)| {
                    script.default_node() != Some(index) && node.name().map(|name| name.as_ref()) == Some(version)
                })
            })
    };
    let mut undeclared: Vec<_> = (explicitly_versioned.iter()).filter(|(_, (version, _))| !declared(version)).collect();
    undeclared.sort_unstable_by_key(|(global, _)| **global);
    undeclared.truncate(if lld { usize::MAX } else { 1 });
    let report = |(global, (version, _)): &(&bald_input_types::GlobalId, &(Vec<u8>, bool))| {
        let g = &resolution.globals[global.index()];
        let file = g.def.section().map_or("<internal>", |r| files[r.file.index()].name);
        let (name, version) = (String::from_utf8_lossy(g.name()), String::from_utf8_lossy(version));
        match lld {
            true => format!("{file}: symbol {name} has undefined version {version}"),
            false => format!("{file}: version node not found for symbol {name}"),
        }
    };
    if undeclared.is_empty() {
        return Ok(());
    }
    let text = undeclared.iter().map(report).collect::<Vec<_>>().join("\n");
    Err(bald_error::message(bald_error_core::ErrorKind::InvalidInput, text).into_anyhow())
}

pub fn check(
    script: &VersionScript,
    resolution: &Resolution<'_>,
    files: &[FileRef<'_>],
    strict: bool,
    explicitly_versioned: &FxHashMap<bald_input_types::GlobalId, (Vec<u8>, bool)>,
    diagnostics: Option<&bald_args_diagnostics::Diagnostics>,
) -> anyhow::Result<()> {
    if script.lld
        && let Some(diagnostics) = diagnostics
    {
        asterisks(script, diagnostics);
    }
    // Both GNU ld and lld report every missing name, not just the first.
    let unreported = std::cell::RefCell::new(Vec::new());
    let report_missing = |name: &[u8], version: Option<&BStr>| -> anyhow::Result<()> {
        if script.lld
            && let Some(diagnostics) = diagnostics.filter(|d| d.recovering_errors())
        {
            diagnostics.warn(format_args!("{}", missing(name, version, true)));
        } else {
            unreported.borrow_mut().push(missing(name, version, script.lld));
        }
        Ok(())
    };
    // The checks below ask about each exact global and its versioned
    // spellings: answer those from one parallel scan, which finds them by
    // length instead of hashing and sorting every lazy definition.
    // Every exact global, walked once and in parallel: a Rust dylib's script
    // lists every export, hundreds of thousands of names.
    let exact: Vec<(&[u8], Option<&BStr>, bool)> = if script.lld || strict {
        use rayon::prelude::*;
        let patterns: Vec<(usize, usize)> = (0..script.nodes.len())
            .flat_map(|node| (0..script.global_count(node)).map(move |pattern| (node, pattern)))
            .collect();
        patterns
            .par_iter()
            .with_min_len(1024)
            .filter_map(|&(node, pattern)| script.exact_global(node, pattern))
            .collect()
    } else {
        Vec::new()
    };
    let expected: Expected<'_> = if script.lld || strict {
        use rayon::prelude::*;
        use std::borrow::Cow;
        let names: Vec<Cow<'_, [u8]>> = (exact.par_iter().with_min_len(1024))
            .flat_map_iter(|&(name, version, _)| {
                let versioned = version.into_iter().flat_map(move |version| {
                    [[name, b"@", version.as_ref()].concat(), [name, b"@@", version.as_ref()].concat()]
                });
                std::iter::once(Cow::Borrowed(name)).chain(versioned.map(Cow::Owned))
            })
            .collect();
        Expected::new(names, LazyDefinition::Absent as u8)
    } else {
        Expected::default()
    };
    let answers = std::sync::OnceLock::new();
    let answer = |name: &[u8]| {
        answers.get_or_init(|| {
            expected_definitions((&resolution.lazy_definitions, &resolution.lazy_default_versions), &expected)
        });
        expected.get(name).map_or(LazyDefinition::Absent, |slot| {
            LazyDefinition::from_code(slot.load(std::sync::atomic::Ordering::Relaxed))
        })
    };
    // Few other names are ever looked up, so the lazy definitions (and their
    // unversioned bases) are only indexed, in parallel, on the first lookup.
    let lazy = std::sync::OnceLock::new();
    let lazy_definition = |name: &[u8]| {
        if script.lld
            && resolution
                .lookup(name)
                .is_some_and(|g| matches!(g.def, Definition::Dynamic { source, .. } if source.dso().is_some()))
        {
            return LazyDefinition::Absent;
        }
        if expected.contains_key(name) {
            return answer(name);
        }
        use rayon::prelude::*;
        use std::hash::BuildHasher as _;
        let hash = |name: &[u8]| rustc_hash::FxBuildHasher.hash_one(name);
        // Sorted by hash, not by bytes: integer comparisons sort millions of
        // names cheaply, and a lookup compares bytes only on a hash match.
        let index: &Vec<(u64, &[u8])> = lazy.get_or_init(|| {
            // An indexed collect writes in place; the few versioned bases join after.
            let mut names: Vec<(u64, &[u8])> =
                resolution.lazy_definitions.par_iter().map(|&name| (hash(name), name)).collect();
            let bases: Vec<(u64, &[u8])> = (resolution.lazy_definitions.par_iter())
                .filter_map(|&name| default_version_base(name).map(|base| (hash(base), name)))
                .collect();
            names.extend(bases);
            names.par_sort_unstable_by_key(|&(hash, _)| hash);
            names
        });
        lazy_definition(index, name, hash(name))
    };
    let has = |name: &[u8]| {
        resolution.lookup(name).is_some_and(|g| defined(g.def))
            || ((script.lld || strict) && lazy_definition(name) != LazyDefinition::Absent)
    };
    // A plain reference can have its own global ID. Its winning versioned
    // spelling, including hidden definitions, owns the version-script policy.
    let explicit = |id: bald_input_types::GlobalId, name: &[u8]| {
        if explicitly_versioned.contains_key(&id) {
            return true;
        }
        let canonical = bald_layout_dyn_common::export_versions::exported_spelling(files, resolution, id);
        if canonical != id && explicitly_versioned.contains_key(&canonical) {
            return true;
        }
        let target = &resolution.globals[canonical.index()];
        target.name() != name && target.name().contains(&b'@') && matches!(target.def, Definition::Section(_))
    };
    let plain = |name: &[u8]| {
        resolution.lookup_idx(name).is_some_and(|id| defined(resolution.globals[id.index()].def) && !explicit(id, name))
            || ((script.lld || strict) && lazy_definition(name) == LazyDefinition::Plain)
    };
    if !strict && !script.lld {
        return Ok(());
    }
    // Duplicate exact assignments retain the first node in LLD, even with
    // --no-undefined-version. GNU requires a definition of each version.
    // Each name's verdict is independent: decide them in parallel (a large
    // shared library's script lists tens of thousands), then report in order.
    #[derive(Clone, Copy)]
    enum Verdict {
        Defined,
        Anonymous,
        Reassigned,
        Missing,
    }
    // A lazy definition answers `Versioned` only through a `name@@VER`
    // alias or an expected spelling that holds `@`. Without either, the
    // anonymous-node test below cannot pass, so it skips the lookup.
    let versioned_possible = !resolution.lazy_default_versions.is_empty()
        || expected.keys().any(|name| bald_byte_search::find(b'@', name).is_some());
    // The answers are needed below when some name is not defined by a live
    // global (or may be versioned); build them here, outside the parallel
    // loop, so no worker waits on another's initialization. A script whose
    // names are all defined by loaded objects (a Rust dylib exports
    // hundreds of thousands) never scans the lazy definitions.
    if !expected.is_empty() {
        use rayon::prelude::*;
        let needed = versioned_possible
            || exact.par_iter().with_min_len(1024).any(|&(name, _, _)| {
                resolution
                    .lookup_idx(name)
                    .is_none_or(|id| !defined(resolution.globals[id.index()].def) || explicit(id, name))
            });
        if needed {
            answer(b"");
        }
    }
    let verdicts: Vec<Verdict> = {
        use rayon::prelude::*;
        exact
            .par_iter()
            .with_min_len(256)
            .map(|&(name, version, assigned)| {
                let live = resolution.lookup_idx(name);
                if script.lld
                    && (live.is_some_and(|id| explicit(id, name))
                        || (live.is_none_or(|id| !defined(resolution.globals[id.index()].def))
                            || !assigned
                            || version.is_none())
                            && versioned_possible
                            && lazy_definition(name) == LazyDefinition::Versioned)
                {
                    return Verdict::Defined;
                }
                if script.lld && version.is_none() && plain(name) && script.classify(name).is_none() {
                    return Verdict::Anonymous;
                }
                if script.lld && !assigned && plain(name) {
                    return Verdict::Reassigned;
                }
                let versioned = |separator: &[u8]| {
                    version.is_some_and(|version| has(&[name, separator, version.as_ref()].concat()))
                };
                if strict
                    && !(assigned && (if script.lld { has(name) } else { plain(name) }))
                    && !versioned(b"@")
                    && !versioned(b"@@")
                {
                    return Verdict::Missing;
                }
                Verdict::Defined
            })
            .collect()
    };
    for (&(name, version, _), verdict) in exact.iter().zip(verdicts) {
        match verdict {
            Verdict::Defined => {}
            Verdict::Anonymous => anonymous_warning(diagnostics, name),
            Verdict::Reassigned => {
                if let Some(diagnostics) = diagnostics {
                    diagnostics.warn(format_args!(
                        "attempt to reassign symbol '{}' of version '{}' to version '{}'",
                        String::from_utf8_lossy(name),
                        label(script.first_exact_version(name)),
                        label(version)
                    ));
                }
            }
            Verdict::Missing => report_missing(name, version)?,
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
    let mut versioned_cpp: FxHashSet<&[u8]> = FxHashSet::default();
    let mut assigned_cpp: Vec<FxHashSet<&[u8]>> =
        (0..if cpp { script.nodes.len() } else { 0 }).map(|_| FxHashSet::default()).collect();
    if cpp {
        use rayon::prelude::*;
        let versions: FxHashMap<_, _> =
            script.nodes.iter().enumerate().filter_map(|(i, n)| n.name().map(|name| (name.as_ref(), i))).collect();
        let found: Vec<(&[u8], Option<usize>)> = (resolution.globals.par_iter().enumerate())
            .filter(|(_, g)| defined(g.def))
            .filter_map(|(index, global)| {
                let at = global.name().iter().position(|&b| b == b'@');
                let base = at.map_or(global.name(), |at| &global.name()[..at]);
                // Undefined-version checks use the same frontend identity as
                // export selection, including explicit .symver definitions.
                let demangled = if script.lld { bald_demangle::llvm(base) } else { bald_demangle::gnu(base) };
                let name = *exact.get(demangled.as_ref().map_or(base, |name| name.as_bytes()))?;
                // A sentinel keeps the collected row the same size as an
                // ordinary assignment and avoids classifying explicit aliases.
                let node = if script.lld
                    && (at.is_some()
                        || explicit(bald_input_types::GlobalId::from_usize_unchecked(index), global.name()))
                {
                    Some(usize::MAX)
                } else if let Some(at) = at {
                    let version = &global.name()[at..];
                    let start = version.iter().position(|&b| b != b'@').unwrap_or(version.len());
                    versions.get(&version[start..]).copied()
                } else {
                    match script.classify_global(&resolution.globals, index, global.name(), true) {
                        Some(ExportVersion::Node(node)) => Some(node),
                        Some(ExportVersion::Base) if script.nodes[0].name.is_none() => Some(0),
                        _ => None,
                    }
                };
                Some((name, node))
            })
            .collect();
        for (name, node) in found {
            if node == Some(usize::MAX) {
                versioned_cpp.insert(name);
            } else if let Some(node) = node {
                assigned_cpp[node].insert(name);
            }
            all_cpp.insert(name);
        }
    }
    if cpp && (script.lld || strict) {
        // In GNU mode this list contains only prevailing claimed IR definitions.
        for &name in &resolution.lazy_definitions {
            // Only @@ supplies a plain lazy alias. A nondefault @ spelling
            // remains literal until its member is extracted, as in LLD.
            let gnu_at = (!script.lld).then(|| name.iter().position(|&b| b == b'@')).flatten();
            let base = gnu_at.map_or_else(|| default_version_base(name).unwrap_or(name), |at| &name[..at]);
            let demangled = if script.lld { bald_demangle::llvm(base) } else { bald_demangle::gnu(base) };
            let Some(&demangled) = exact.get(demangled.as_ref().map_or(base, |name| name.as_bytes())) else {
                continue;
            };
            all_cpp.insert(demangled);
            if let Some(at) = gnu_at {
                let version = &name[at..];
                let version = &version[version.iter().position(|&b| b != b'@').unwrap_or(version.len())..];
                for (index, node) in script.nodes.iter().enumerate() {
                    if node.name().is_some_and(|name| AsRef::<[u8]>::as_ref(name) == version) {
                        assigned_cpp[index].insert(demangled);
                    }
                }
                continue;
            }
            if base.len() != name.len() {
                versioned_cpp.insert(demangled);
                continue;
            }
            if !script.lld {
                let node = match script.classify(base) {
                    Some(ExportVersion::Node(node)) => Some(node),
                    Some(ExportVersion::Base) if script.nodes[0].name.is_none() => Some(0),
                    _ => None,
                };
                if let Some(node) = node {
                    assigned_cpp[node].insert(demangled);
                }
                continue;
            }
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
            if script.lld && versioned_cpp.contains(name) {
                continue;
            }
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
                report_missing(name, node.name())?;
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
                    report_missing(name, Some(b"local".as_bstr()))?;
                }
            }
        }
        if script.lld && strict {
            for pattern in node.patterns(true, true) {
                if let Some(name) = pattern.exact_name()
                    && !all_cpp.contains(name)
                {
                    report_missing(name, node.name())?;
                }
            }
        }
    }
    let unreported = unreported.into_inner();
    if !unreported.is_empty() {
        return Err(bald_error::invalid_invocation(unreported.join("\n")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lazy_default_alias_owns_plain_collision_in_either_order() {
        let plain = (7, b"foo".as_slice());
        let alias = (7, b"foo@@V2".as_slice());
        for index in [[plain, alias], [alias, plain]] {
            assert_eq!(lazy_definition(&index, b"foo", 7), LazyDefinition::Versioned);
        }
        assert_eq!(lazy_definition(&[plain], b"foo", 7), LazyDefinition::Plain);
    }

    #[test]
    fn lazy_lookup_checks_bytes_across_hash_collisions_and_version_kinds() {
        let index = [(3, b"elsewhere".as_slice()), (7, b"foo@@V2".as_slice()), (7, b"bar@V1".as_slice())];
        assert_eq!(lazy_definition(&index, b"foo", 7), LazyDefinition::Versioned);
        assert_eq!(lazy_definition(&index, b"foo@@V2", 7), LazyDefinition::Versioned);
        assert_eq!(lazy_definition(&index, b"bar@V1", 7), LazyDefinition::Versioned);
        assert_eq!(lazy_definition(&index, b"bar", 7), LazyDefinition::Absent);
        assert_eq!(lazy_definition(&index, b"missing", 7), LazyDefinition::Absent);
        assert_eq!(lazy_definition(&index, b"elsewhere", 3), LazyDefinition::Plain);
        assert_eq!(lazy_definition(&index, b"missing", 9), LazyDefinition::Absent);
    }
}
