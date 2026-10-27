//! Target-filtered JSON text-stub properties.
use serde_json::Value;
/// Is this a version 5 (JSON) stub? The version key may come anywhere:
/// LLVM's writer sorts the keys, which puts it after the whole library.
#[inline]
pub fn is_json_tbd(data: &[u8]) -> bool {
    let data = data.trim_ascii_start();
    data.starts_with(b"{") && memchr::memmem::find(data, b"\"tapi_tbd_version\"").is_some()
}

/// Entries in a library array.
#[inline]
pub fn entries<'a>(library: &'a Value, key: &str) -> std::slice::Iter<'a, Value> {
    library
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
}

/// The strings of `value[key]`; non-strings are skipped.
#[inline]
pub fn strings<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a str> {
    entries(value, key).filter_map(Value::as_str)
}

/// Whether `targets` (`arm64-macos`, ...) name the link's architecture.
#[inline]
pub fn arch_matches<'a>(arch: Option<&str>, mut targets: impl Iterator<Item = &'a str>) -> bool {
    arch.is_none_or(|a| targets.any(|t| bald_macho_tbd_syntax::matches_target(a, t)))
}

/// Read stub search paths only on an external re-export miss, like LC_RPATH.
pub fn rpaths(data: &[u8], arch: Option<&str>) -> Vec<String> {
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

/// The first applicable parent framework determines the library family.
pub fn parent_umbrella(library: &Value, live: impl Fn(&Value) -> bool) -> String {
    entries(library, "parent_umbrellas")
        .find(|entry| live(entry))
        .and_then(|entry| entry.get("umbrella"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}
