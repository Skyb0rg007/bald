//! JSON TAPI schema validation independent of target selection/export collection.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use serde_json::{Map, Value};

#[inline]
fn entries<'a>(object: &'a Map<String, Value>, key: &str) -> &'a [Value] {
    object
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// LLVM intentionally consumes only the first install-name record.
#[inline]
pub fn install_name(library: &Value) -> Option<&str> {
    library
        .get("install_names")?
        .as_array()?
        .first()?
        .get("name")?
        .as_str()
}

/// Missing/non-string values default; malformed first records do not.
pub fn version(library: &Value, key: &str) -> Result<Option<u32>> {
    let Some(first) = library
        .get(key)
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    else {
        return Ok(None);
    };
    let object = first
        .as_object()
        .with_context(|| format!("invalid {key} section"))?;
    let Some(text) = object.get("version").and_then(Value::as_str) else {
        return Ok(None);
    };
    bald_macho_tbd_syntax::parse_dotted(text)
        .map(Some)
        .with_context(|| format!("invalid {key} version {text:?}"))
}

#[inline]
fn strings_valid(values: &[Value]) -> bool {
    // All input is already parsed; a branchless fold lets LLVM vectorize the
    // enum-discriminant check without changing the field's error diagnostic.
    values
        .iter()
        .fold(true, |valid, value| valid & value.is_string())
}

fn string_array(object: &Map<String, Value>, key: &str) -> Result<()> {
    ensure!(strings_valid(entries(object, key)), "invalid {key} section");
    Ok(())
}

/// LLVM's JSON integer accessor accepts an exactly integral floating number.
fn integer(value: &Value) -> bool {
    value.as_i64().is_some()
        || value.as_f64().is_some_and(|value| {
            (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&value)
                && value.fract() == 0.0
        })
}

fn first_object<'a>(value: &'a Value, key: &str) -> Result<Option<&'a Map<String, Value>>> {
    value
        .as_array()
        .and_then(|a| a.first())
        .map(|first| {
            first
                .as_object()
                .with_context(|| format!("invalid {key} section"))
        })
        .transpose()
}

// Deployment versions use LLVM VersionTuple, not the 16/8/8 dylib packed value.
// Decimal accumulation wraps as unsigned; build/subbuild have their own bounds.
fn deployment_version(text: &str) -> bool {
    let mut components = 0;
    for component in text.split('.') {
        components += 1;
        if component.is_empty() || components > 5 {
            return false;
        }
        let Some(value) = component.bytes().try_fold(0u32, |value, byte| {
            byte.is_ascii_digit()
                .then(|| value.wrapping_mul(10).wrapping_add(u32::from(byte - b'0')))
        }) else {
            return false;
        };
        if (components == 4 && value >= 1 << 20) || (components == 5 && value >= 1 << 10) {
            return false;
        }
    }
    true
}

fn known_target(target: &str) -> bool {
    let Some((arch, platform)) = target.split_once('-') else {
        return false;
    };
    let arch = matches!(
        arch,
        "i386"
            | "x86_64"
            | "x86_64h"
            | "armv4t"
            | "armv6"
            | "armv5"
            | "armv7"
            | "armv7s"
            | "armv7k"
            | "armv6m"
            | "armv7m"
            | "armv7em"
            | "armv8m.main"
            | "armv8m.base"
            | "armv8.1m.main"
            | "arm64"
            | "arm64e"
            | "arm64_32"
            | "riscv32"
    );
    arch && (matches!(
        platform,
        "macos"
            | "ios"
            | "tvos"
            | "watchos"
            | "bridgeos"
            | "maccatalyst"
            | "ios-simulator"
            | "tvos-simulator"
            | "watchos-simulator"
            | "driverkit"
            | "xros"
            | "xros-simulator"
    ) || platform
        .strip_prefix('<')
        .and_then(|p| p.strip_suffix('>'))
        .filter(|p| !p.is_empty() && p.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|p| p.parse::<u64>().ok())
        .is_some_and(|p| p as u32 != 0))
}

fn targets(object: &Map<String, Value>, arch: Option<&str>) -> Result<bool> {
    let targets = object
        .get("target_info")
        .and_then(Value::as_array)
        .context("invalid targets section")?;
    let mut selected = arch.is_none();
    for target in targets {
        let target = target.as_object().context("invalid target section")?;
        let name = target
            .get("target")
            .and_then(Value::as_str)
            .context("invalid target section")?;
        if let Some(arch) = arch
            && name.contains('-')
            && bald_macho_tbd_syntax::matches_target(arch, name)
            && (arch.contains('-') || known_target(name))
        {
            selected = true;
        }
        // Unknown target pairs are ignored before min_deployment in LLVM.
        if let Some(value) = target.get("min_deployment").and_then(Value::as_str)
            && known_target(name)
        {
            ensure!(deployment_version(value), "invalid min_deployment section");
        }
    }
    Ok(selected)
}

fn symbols(value: &Value, key: &str) -> Result<()> {
    for record in value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
    {
        let data = record.get("data").and_then(Value::as_object);
        let text = record.get("text").and_then(Value::as_object);
        ensure!(data.is_some() || text.is_some(), "invalid {key} section");
        for section in [data, text].into_iter().flatten() {
            for (key, value) in section {
                if matches!(
                    key.as_str(),
                    "global"
                        | "weak"
                        | "thread_local"
                        | "objc_class"
                        | "objc_eh_type"
                        | "objc_ivar"
                ) {
                    ensure!(
                        value
                            .as_array()
                            .is_none_or(|a| a.iter().all(Value::is_string)),
                        "invalid {key} section"
                    );
                }
            }
        }
    }
    Ok(())
}

/// Validate every library, including versions on architecture-excluded children.
pub fn validate(root: &Value) -> Result<()> {
    validate_impl::<true>(root)
}

/// Structural validation for consumers that call `version` for both version
/// fields on EVERY library before selection, avoiding a duplicate numeric pass.
pub fn validate_structure(root: &Value) -> Result<()> {
    validate_impl::<false>(root)
}

/// Fuse required target validation with selection. Every record is checked,
/// including records after a matching architecture. Versions remain the
/// consuming parser's responsibility before acting on the returned selection.
pub fn validate_library_for_arch(library: &Value, arch: Option<&str>) -> Result<bool> {
    validate_library::<false>(library, arch)
}

fn validate_impl<const VERSIONS: bool>(root: &Value) -> Result<()> {
    let main = root.get("main_library").context("no main_library")?;
    let libraries = root
        .get("libraries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    for library in std::iter::once(main).chain(libraries) {
        validate_library::<VERSIONS>(library, None)?;
    }
    Ok(())
}

fn validate_library<const VERSIONS: bool>(library: &Value, arch: Option<&str>) -> Result<bool> {
    let object = library.as_object().context("invalid library section")?;
    let selected = targets(object, arch)?;
    ensure!(
        install_name(library).is_some(),
        "invalid install_names/name section"
    );
    // Visit only present optional fields; ordinary documents need no missing
    // key searches for flags, umbrellas, clients, ABI or reexport metadata.
    for (key, value) in object {
        match key.as_str() {
            "current_versions" | "compatibility_versions" if VERSIONS => {
                version(library, key)?;
            }
            "swift_abi" => {
                if let Some(abi) = first_object(value, key)? {
                    ensure!(abi.get("abi").is_some_and(integer), "invalid abi section");
                }
            }
            "flags" => {
                if let Some(flags) = first_object(value, key)? {
                    string_array(flags, "attributes")?;
                }
            }
            "parent_umbrellas" => {
                for umbrella in value.as_array().into_iter().flatten() {
                    let umbrella = umbrella
                        .as_object()
                        .context("invalid parent_umbrellas section")?;
                    ensure!(
                        umbrella.get("umbrella").is_some_and(Value::is_string),
                        "invalid umbrella section"
                    );
                }
            }
            "allowable_clients" | "reexported_libraries" => {
                let names = if key == "allowable_clients" {
                    "clients"
                } else {
                    "names"
                };
                for record in value
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_object)
                {
                    string_array(record, names)?;
                }
            }
            "exported_symbols" | "reexported_symbols" | "undefined_symbols" => symbols(value, key)?,
            _ => {}
        }
    }
    Ok(selected)
}
