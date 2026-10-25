//! TAPI text stubs, version 5: the JSON form (`"tapi_tbd_version": 5`).
use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::{Inlined, MachoDylib, parse_dotted};

/// Is this a version 5 (JSON) stub? The version key may come anywhere:
/// LLVM's writer sorts the keys, which puts it after the whole library.
pub(crate) fn is_json_tbd(data: &[u8]) -> bool {
    let data = data.trim_ascii_start();
    data.starts_with(b"{") && memchr::memmem::find(data, b"\"tapi_tbd_version\"").is_some()
}

/// Entries in a library array.
fn entries<'a>(library: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    library
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// The strings of `value[key]`; non-strings are skipped.
fn strings<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a str> {
    entries(value, key).filter_map(Value::as_str)
}

/// A version entry: `"1.2.3"`, or a bare number some writers emit.
fn version(library: &Value, key: &str) -> Result<Option<u32>> {
    let Some(value) = entries(library, key).next().and_then(|e| e.get("version")) else {
        return Ok(None);
    };
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => bail!("invalid {key}"),
    };
    parse_dotted(&text)
        .map(Some)
        .with_context(|| format!("invalid {key} {text:?}"))
}

/// Whether `targets` (`arm64-macos`, ...) name the link's architecture.
fn arch_matches<'a>(arch: Option<&str>, mut targets: impl Iterator<Item = &'a str>) -> bool {
    arch.is_none_or(|a| targets.any(|t| bald_macho_tbd_syntax::matches_target(a, t)))
}

pub(crate) fn parse<const EXPORTS: bool>(
    text: &str,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> Result<MachoDylib> {
    parse_value::<EXPORTS>(
        serde_json::from_str(text).context("invalid JSON")?,
        arch,
        keep,
    )
}

pub(crate) fn parse_value<const EXPORTS: bool>(
    root: Value,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> Result<MachoDylib> {
    if root.get("tapi_tbd_version").and_then(Value::as_u64) != Some(5) {
        bail!("unsupported tapi_tbd_version");
    }
    let main = root.get("main_library").context("no main_library")?;
    // An entry without `targets` applies to every target of its library.
    let entry_live = |entry: &Value| {
        entry.get("targets").is_none() || arch_matches(arch, strings(entry, "targets"))
    };
    let install_name = |library: &Value| {
        entries(library, "install_names")
            .find_map(|e| e.get("name").and_then(Value::as_str))
            .map(str::to_string)
    };
    let mut dylib = MachoDylib {
        thread_local_exports: Vec::new(),
        install_name: install_name(main).context("text stub has no install_names")?,
        exports: Vec::new(),
        weak_exports: Vec::new(),
        reexported: Vec::new(),
        compatibility_version: version(main, "compatibility_versions")?.unwrap_or(0x1_0000),
        current_version: version(main, "current_versions")?.unwrap_or(0x1_0000),
        own_exports: 0,
        inlined: Vec::new(),
        allowable_clients: Vec::new(),
    };
    let inlined = entries(&root, "libraries");
    for (index, library) in std::iter::once(main).chain(inlined).enumerate() {
        let live = library.get("target_info").is_none()
            || arch_matches(
                arch,
                entries(library, "target_info")
                    .filter_map(|t| t.get("target").and_then(Value::as_str)),
            );
        if index > 0 {
            if !live {
                continue;
            }
            dylib.inlined.push(Inlined {
                install_name: install_name(library).unwrap_or_default(),
                exports: dylib.exports.len()..0,
                weak_exports: dylib.weak_exports.len()..0,
                compatibility_version: version(library, "compatibility_versions")?
                    .unwrap_or(0x1_0000),
                current_version: version(library, "current_versions")?.unwrap_or(0x1_0000),
                reexported: false,
                allowable_clients: entries(library, "allowable_clients").next().is_some(),
            });
        }
        if index == 0 && live {
            dylib.allowable_clients.extend(
                entries(library, "allowable_clients")
                    .flat_map(|entry| strings(entry, "clients").map(str::to_owned)),
            );
        }
        if live {
            for entry in entries(library, "reexported_libraries").filter(|e| entry_live(e)) {
                dylib
                    .reexported
                    .extend(strings(entry, "names").map(str::to_string));
            }
        }
        if !live {
            if index == 0 {
                bail!(
                    "text stub is incompatible with architecture {}",
                    arch.unwrap_or_default()
                );
            }
            continue;
        }
        let lists =
            entries(library, "exported_symbols").chain(entries(library, "reexported_symbols"));
        for entry in lists.filter(|e| entry_live(e)) {
            for section in ["data", "text"]
                .into_iter()
                .filter_map(|key| entry.get(key))
            {
                if EXPORTS {
                    symbols(section, keep, &mut dylib);
                } else {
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
    for library in &mut dylib.inlined {
        library.reexported = dylib.reexported.contains(&library.install_name);
    }
    let inlined = &dylib.inlined;
    (dylib.reexported).retain(|name| !inlined.iter().any(|library| library.install_name == *name));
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
