//! The warnings a full PE link printed, kept beside its relink cache
//! (`<cache>.pe-warnings`), so that a relink that does not link in full
//! prints them again, as the full link it stands for would.
use bald_cache_codec::{Cursor, write_blob, write_usize};
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"BPEWARN1";

/// Where a cache's warnings are kept.
pub(crate) fn path(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".pe-warnings")
}

/// Drop the recorded warnings before a full link: a relink finds none, and
/// links in full, until the link records its own.
pub fn forget(cache: &Path) {
    let _ = std::fs::remove_file(path(cache));
}

/// Record a full link's warnings (none is a record too).
pub fn save(cache: &Path, warnings: &[String]) {
    let mut bytes = MAGIC.to_vec();
    write_usize(&mut bytes, warnings.len());
    for warning in warnings {
        write_blob(&mut bytes, warning.as_bytes());
    }
    let path = path(cache);
    let saved = bald_atomic_write::replace(&path, &bytes);
    if saved.is_err() {
        let _ = std::fs::remove_file(&path);
    }
}

/// The warnings the full link recorded, if it recorded them. Anything but
/// a regular file there (a FIFO, say) reads as no record, without waiting.
pub fn load(cache: &Path) -> Option<Vec<String>> {
    let bytes = bald_input_cache_io::read_regular(&path(cache)).ok()?;
    let mut cursor = Cursor::new(bytes.strip_prefix(MAGIC)?);
    let warnings = cursor.list(8, |c| Some(String::from_utf8_lossy(c.blob()?).into_owned()))?;
    cursor.is_done().then_some(warnings)
}

/// lld-link's LNK4217: (file, symbol, definer).
fn local_import(warning: &str) -> Option<(&str, &str, &str)> {
    let rest = warning.strip_suffix(") [LNK4217]")?;
    let (file, rest) = rest.split_once(": locally defined symbol imported: ")?;
    let (symbol, definer) = rest.split_once(" (defined in ")?;
    Some((file, symbol, definer))
}

/// Whether an input's bytes, an object, have an external symbol, defined
/// or not, whose name `matches`.
fn has_symbol(name: &str, bytes: &[u8], matches: impl Fn(&[u8]) -> bool, defined: bool) -> bool {
    bald_coff::CoffObject::parse(name, bytes).is_ok_and(|object| {
        object.symbols.iter().any(|s| {
            s.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                && (s.section_number > 0) == defined
                && matches(object.symbol_name(s))
        })
    })
}

/// The recorded warnings a relink that changed `changed` (each input's
/// name as the link names it, and its bytes) and removed `removed` still
/// prints, or why it must link in full. A warning that names no changed
/// input still holds. One that names a changed input is a full link's to
/// give, but for LNK4217, which holds while the object still imports the
/// symbol and its definer still defines it.
pub fn replay<'d>(
    recorded: &[String],
    changed: impl IntoIterator<Item = (String, &'d [u8])>,
    removed: impl IntoIterator<Item = String>,
) -> Result<Vec<String>, String> {
    replay_with_weak(recorded, changed, removed, |_, _| false)
}
/// The caller authenticates exact private-weak diagnostic ownership. Every
/// other warning retains the ordinary conservative replay rules.
pub fn replay_with_weak<'d>(
    recorded: &[String],
    changed: impl IntoIterator<Item = (String, &'d [u8])>,
    removed: impl IntoIterator<Item = String>,
    mut weak: impl FnMut(&str, &str) -> bool,
) -> Result<Vec<String>, String> {
    let changed: Vec<(String, &[u8])> = changed.into_iter().collect();
    let changed: Vec<(&str, &[u8])> = changed.iter().map(|(n, d)| (n.as_str(), *d)).collect();
    let removed: Vec<String> = removed.into_iter().collect();
    let removed: Vec<&str> = removed.iter().map(String::as_str).collect();
    let mut kept = Vec::new();
    for warning in recorded {
        let names = (changed.iter().map(|c| c.0)).chain(removed.iter().copied());
        let mut named = names.filter(|name| !name.is_empty() && warning.contains(name));
        let Some(first) = named.next() else {
            kept.push(warning.clone());
            continue;
        };
        let refused = || format!("a warning the full link printed names {first}");
        let bytes = |name: &str| changed.iter().find(|c| c.0 == name).map(|c| c.1);
        if let Some((symbol, file)) = duplicate_weak_warning(warning)
            && weak(symbol, file)
        {
            kept.push(warning.clone());
            continue;
        }
        let Some((file, symbol, definer)) = local_import(warning) else {
            return Err(refused());
        };
        // Named only within an archive member's name, say: a full link tells.
        let whole = |name: &str| bytes(name).is_some() || removed.contains(&name);
        if !whole(file) && !whole(definer) {
            return Err(refused());
        }
        let defines = match bytes(definer) {
            Some(data) => has_symbol(definer, data, |name| name == symbol.as_bytes(), true),
            None => !removed.contains(&definer),
        };
        if !defines {
            return Err(refused());
        }
        let slot = format!("__imp_{symbol}");
        let imports = match bytes(file) {
            Some(data) if has_symbol(file, data, |name| name == slot.as_bytes(), false) => true,
            // The warning names an alias's target, which the object may
            // import by the alias's name: only a full link tells.
            Some(data) if has_symbol(file, data, |name| name.starts_with(b"__imp_"), false) => {
                return Err(refused());
            }
            Some(_) => false,
            None => !removed.contains(&file),
        };
        if imports {
            kept.push(warning.clone());
        }
    }
    Ok(kept)
}

/// Exact cold weak-duplicate spelling; identity authentication is separate.
pub fn duplicate_weak_warning(warning: &str) -> Option<(&str, &str)> {
    let (symbol, file) = warning.strip_prefix("duplicate symbol: ")?.split_once("\n>>> defined at ")?;
    (!symbol.is_empty() && !file.is_empty() && !symbol.contains('\n') && !file.contains('\n')).then_some((symbol, file))
}

const GUARD_SIZE_WARNINGS: [&str; 3] = [
    "'_load_config_used' structure too small to include GuardFlags",
    "'_load_config_used' structure too small to include GuardLongJumpTargetCount",
    "'_load_config_used' structure too small to include GuardEHContinuationCount",
];

fn guard_size_warning(size: u32, pe32: bool, guard: [bool; 3]) -> Option<&'static str> {
    let ends = if pe32 { [0x5c, 0x78, 0xac] } else { [0x94, 0xc0, 0x118] };
    guard[0]
        .then(|| {
            ends.into_iter()
                .zip(guard)
                .enumerate()
                .find(|&(_, (end, enabled))| enabled && size < end)
                .map(|(i, _)| GUARD_SIZE_WARNINGS[i])
        })
        .flatten()
}

/// Dependent-load and CFG size diagnostics follow the committed directory,
/// including null links after a warning-ledger write failed. Other warnings
/// retain their proof.
pub fn refresh_metadata<'a>(
    recorded: &'a [String],
    configured: bool,
    guard: [bool; 3],
    output: &Path,
) -> std::io::Result<std::borrow::Cow<'a, [String]>> {
    use bald_pe_write_headers::{MISSING_GUARD_CONFIG_WARNING, MISSING_LOAD_CONFIG_WARNING, SMALL_LOAD_CONFIG_WARNING};
    if !configured && !guard[0] {
        return Ok(std::borrow::Cow::Borrowed(recorded));
    }
    let file = std::fs::File::open(output)?;
    let mut dos = [0; 64];
    bald_input_cache_io::read_exact_at(&file, &mut dos, 0)?;
    let at = u64::from(u32::from_le_bytes(dos[60..64].try_into().unwrap()));
    let mut pe = [0; 26];
    bald_input_cache_io::read_exact_at(&file, &mut pe, at)?;
    let pe32 = match pe[24..26] {
        [0x0b, 1] => true,
        [0x0b, 2] => false,
        _ => return Err(std::io::Error::other("unreadable PE optional header")),
    };
    if dos[..2] != *b"MZ" || pe[..4] != *b"PE\0\0" {
        return Err(std::io::Error::other("unreadable PE header"));
    }
    let mut directory = [0; 8];
    bald_input_cache_io::read_exact_at(&file, &mut directory, at + 24 + if pe32 { 96 } else { 112 } + 10 * 8)?;
    let rva = u32::from_le_bytes(directory[..4].try_into().unwrap());
    let size = u32::from_le_bytes(directory[4..].try_into().unwrap());
    let mut warnings: Vec<_> = recorded
        .iter()
        .filter(|w| {
            !(configured && matches!(w.as_str(), MISSING_LOAD_CONFIG_WARNING | SMALL_LOAD_CONFIG_WARNING))
                && !(guard[0]
                    && (w.as_str() == MISSING_GUARD_CONFIG_WARNING || GUARD_SIZE_WARNINGS.contains(&w.as_str())))
        })
        .cloned()
        .collect();
    if guard[0] && rva == 0 {
        warnings.push(MISSING_GUARD_CONFIG_WARNING.into());
    }
    if rva != 0 {
        warnings.extend(guard_size_warning(size, pe32, guard).map(str::to_owned));
    }
    if configured {
        warnings.extend(bald_pe_write_headers::dependent_load_warning((rva != 0).then_some(size), pe32));
    }
    Ok(std::borrow::Cow::Owned(warnings))
}

#[cfg(test)]
mod tests {
    use super::{GUARD_SIZE_WARNINGS, guard_size_warning};

    #[test]
    fn guard_warnings_follow_architecture_size_and_enabled_fields() {
        for pe32 in [false, true] {
            let ends = if pe32 { [0x5c, 0x78, 0xac] } else { [0x94, 0xc0, 0x118] };
            for (i, end) in ends.into_iter().enumerate() {
                let mut enabled = [true, false, false];
                enabled[i] = true;
                assert_eq!(guard_size_warning(end - 1, pe32, enabled), Some(GUARD_SIZE_WARNINGS[i]));
                assert_eq!(guard_size_warning(end, pe32, enabled), None);
            }
            assert_eq!(guard_size_warning(0, pe32, [false; 3]), None);
            assert_eq!(guard_size_warning(u32::MAX, pe32, [true; 3]), None);
        }
    }
}

#[cfg(test)]
mod weak_replay_tests {
    use super::{duplicate_weak_warning, replay, replay_with_weak};
    #[test]
    fn only_exact_certified_weak_diagnostic_replays_unchanged() {
        let warning = "duplicate symbol: hook\n>>> defined at b.obj".to_owned();
        let changed = || [("b.obj".to_owned(), b"changed".as_slice())];
        assert!(replay(std::slice::from_ref(&warning), changed(), []).is_err());
        assert_eq!(
            replay_with_weak(std::slice::from_ref(&warning), changed(), [], |symbol, file| symbol == "hook"
                && file == "b.obj")
            .unwrap(),
            [warning]
        );
        let unknown = "arbitrary warning names b.obj".to_owned();
        assert!(replay_with_weak(&[unknown], changed(), [], |_, _| true).is_err());
        assert!(duplicate_weak_warning("duplicate symbol: hook\n>>> defined at b.obj\nextra").is_none());
        assert!(duplicate_weak_warning("duplicate symbol: \n>>> defined at b.obj").is_none());
    }
}
