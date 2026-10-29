//! TAPI text stubs, version 5: the JSON form (`"tapi_tbd_version": 5`).
use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::{Inlined, MachoDylib};
use bald_macho_tbd_json_schema::version;

/// Is this a version 5 (JSON) stub? The version key may come anywhere:
/// LLVM's writer sorts the keys, which puts it after the whole library.
pub(crate) fn is_json_tbd(data: &[u8]) -> bool {
    let data = data.trim_ascii_start();
    data.starts_with(b"{") && memchr::memmem::find(data, b"\"tapi_tbd_version\"").is_some()
}

/// Entries in a library array.
fn entries<'a>(library: &'a Value, key: &str) -> std::slice::Iter<'a, Value> {
    library
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
}

/// The strings of `value[key]`; non-strings are skipped.
fn strings<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a str> {
    entries(value, key).filter_map(Value::as_str)
}

/// Whether `targets` (`arm64-macos`, ...) name the link's architecture.
fn arch_matches<'a>(arch: Option<&str>, mut targets: impl Iterator<Item = &'a str>) -> bool {
    arch.is_none_or(|a| targets.any(|t| bald_macho_tbd_syntax::matches_target(a, t)))
}

pub(crate) fn parse<const EXPORTS: bool>(
    text: &str,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
    implicit: bool,
) -> Result<MachoDylib> {
    let value = serde_json::from_str(text).context("invalid JSON")?;
    parse_value::<EXPORTS, true>(value, arch, keep, implicit)
}

pub(crate) fn parse_value<const EXPORTS: bool, const JSON: bool>(
    root: Value,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
    implicit: bool,
) -> Result<MachoDylib> {
    if root.get("tapi_tbd_version").and_then(Value::as_u64) != Some(5) {
        bail!("unsupported tapi_tbd_version");
    }
    let main = root.get("main_library").context("no main_library")?;
    // An entry without `targets` applies to every target of its library.
    let entry_live = |entry: &Value, install: &str, implicit: bool| {
        if !JSON {
            return entry.get("targets").is_none()
                || arch.is_none_or(|arch| {
                    strings(entry, "targets").any(|target| {
                        bald_macho_tbd_policy::target(arch, target, install, implicit)
                    })
                });
        }
        let Some(targets) = entry.get("targets").and_then(Value::as_array) else {
            return true;
        };
        if targets.is_empty() {
            return false;
        }
        targets.iter().any(|target| {
            target.as_str().is_none_or(|target| {
                arch.is_none_or(|arch| {
                    target.contains('-')
                        && bald_macho_tbd_policy::target(arch, target, install, implicit)
                })
            })
        })
    };
    let client_live = |entry: &Value| {
        entry
            .get("targets")
            .and_then(Value::as_array)
            .is_none_or(|a| !a.is_empty())
    };
    let mut child_edges = Vec::<String>::new();
    let mut child_ranges = Vec::<std::ops::Range<usize>>::new();
    let mut dylib = MachoDylib {
        app_extension_unsafe: entries(main, "flags").next().is_some_and(|entry| {
            strings(entry, "attributes").any(|flag| flag == "not_app_extension_safe")
        }),
        warnings: Vec::new(),
        dead_strippable: false,
        thread_local_exports: Vec::new(),
        install_name: bald_macho_tbd_json_schema::install_name(main)
            .context("invalid install_names/name section")?
            .to_owned(),
        exports: Vec::new(),
        weak_exports: Vec::new(),
        reexported: Vec::new(),
        compatibility_version: version(main, "compatibility_versions")?.unwrap_or(0x1_0000),
        current_version: version(main, "current_versions")?.unwrap_or(0x1_0000),
        own_exports: 0,
        inlined: Vec::new(),
        allowable_clients: Vec::new(),
    };
    let mut root_live = true;
    let inlined = entries(&root, "libraries");
    for (index, library) in std::iter::once(main).chain(inlined).enumerate() {
        let install = bald_macho_tbd_json_schema::install_name(library).unwrap_or_default();
        let implicit_here = implicit || index > 0;
        let (compatibility_version, current_version) = if index == 0 {
            (dylib.compatibility_version, dylib.current_version)
        } else {
            (
                version(library, "compatibility_versions")?.unwrap_or(0x1_0000),
                version(library, "current_versions")?.unwrap_or(0x1_0000),
            )
        };
        let live = if JSON {
            bald_macho_tbd_json_schema::validate_library_for_arch(library, arch)?
        } else {
            library
                .get("target_info")
                .and_then(Value::as_array)
                .is_none_or(|targets| {
                    arch_matches(
                        arch,
                        targets
                            .iter()
                            .filter_map(|t| t.get("target").and_then(Value::as_str)),
                    )
                })
        };
        let live = live
            || arch.is_some_and(|arch| {
                entries(library, "target_info").any(|target| {
                    target
                        .get("target")
                        .and_then(Value::as_str)
                        .is_some_and(|target| {
                            bald_macho_tbd_policy::target(arch, target, install, implicit_here)
                        })
                })
            });
        if index == 0 {
            root_live = live;
        }
        if index > 0 {
            if !live {
                continue;
            }
            dylib.inlined.push(Inlined {
                install_name: bald_macho_tbd_json_schema::install_name(library)
                    .unwrap_or_default()
                    .to_owned(),
                exports: dylib.exports.len()..0,
                weak_exports: dylib.weak_exports.len()..0,
                compatibility_version,
                current_version,
                reexported: false,
                allowable_clients: entries(library, "allowable_clients").any(client_live),
            });
        }
        if index == 0 && live {
            dylib.allowable_clients.extend(
                entries(library, "allowable_clients")
                    .filter(|e| client_live(e))
                    .flat_map(|entry| strings(entry, "clients").map(str::to_owned)),
            );
        }
        let edge_start = child_edges.len();
        if live {
            for entry in entries(library, "reexported_libraries")
                .filter(|e| entry_live(e, install, implicit_here))
            {
                let edges = if index == 0 {
                    &mut dylib.reexported
                } else {
                    &mut child_edges
                };
                edges.extend(strings(entry, "names").map(str::to_string));
            }
        }
        if index > 0 && child_edges.len() != edge_start {
            child_ranges.resize(dylib.inlined.len(), 0..0);
            *child_ranges.last_mut().unwrap() = edge_start..child_edges.len();
        }
        if !live {
            continue;
        }
        let lists =
            entries(library, "exported_symbols").chain(entries(library, "reexported_symbols"));
        for entry in lists.filter(|e| entry_live(e, install, implicit_here)) {
            for section in ["data", "text"]
                .into_iter()
                .filter_map(|key| entry.get(key))
            {
                if EXPORTS {
                    symbols(section, keep, &mut dylib);
                } else {
                    dylib.exports.extend(
                        strings(section, "global")
                            .filter(|name| name.starts_with("$ld$"))
                            .map(|name| name.as_bytes().to_vec()),
                    );
                    dylib
                        .weak_exports
                        .extend(strings(section, "weak").map(|name| name.as_bytes().to_vec()));
                }
            }
        }
        if index > 0
            && let Some(library) = dylib.inlined.last_mut()
        {
            library.exports.end = dylib.exports.len();
            library.weak_exports.end = dylib.weak_exports.len();
        }
    }
    // Validate every document before rejecting the root architecture.
    if !root_live {
        bail!(
            "text stub is incompatible with architecture {}",
            arch.unwrap_or_default()
        );
    }
    crate::reexports::resolve(&mut dylib, &mut child_edges, &child_ranges);
    dylib.own_exports = dylib.exports.len();
    Ok(dylib)
}

/// One `data` or `text` symbol set: globals, weak and thread-local names
/// as written, and the Objective-C runtime names built from the bare ones.
fn symbols(section: &Value, keep: &dyn Fn(&[u8]) -> bool, dylib: &mut MachoDylib) {
    let mut push = |name: Vec<u8>| {
        if keep(&name) {
            dylib.exports.push(name);
        }
    };
    for name in strings(section, "thread_local").filter(|name| keep(name.as_bytes())) {
        dylib.thread_local_exports.push(name.as_bytes().to_vec());
    }
    for name in strings(section, "global").chain(strings(section, "thread_local")) {
        push(name.as_bytes().to_vec());
    }
    for name in strings(section, "objc_class") {
        push(format!("_OBJC_CLASS_$_{name}").into_bytes());
        push(format!("_OBJC_METACLASS_$_{name}").into_bytes());
    }
    for name in strings(section, "objc_eh_type") {
        push(format!("_OBJC_EHTYPE_$_{name}").into_bytes());
    }
    for name in strings(section, "objc_ivar") {
        push(format!("_OBJC_IVAR_$_{name}").into_bytes());
    }
    for name in strings(section, "weak") {
        dylib.weak_exports.push(name.as_bytes().to_vec());
        push(name.as_bytes().to_vec());
    }
}

/// Read stub search paths only on an external re-export miss, like LC_RPATH.
pub(crate) fn rpaths(data: &[u8], arch: Option<&str>) -> Vec<String> {
    let Ok(root) = serde_json::from_slice::<Value>(data) else {
        return Vec::new();
    };
    let Some(main) = root.get("main_library") else {
        return Vec::new();
    };
    entries(main, "rpaths")
        .filter(|entry| {
            entry.get("targets").is_none() || arch_matches(arch, strings(entry, "targets"))
        })
        .flat_map(|entry| strings(entry, "paths"))
        .map(str::to_owned)
        .collect()
}
