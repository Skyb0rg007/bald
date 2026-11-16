//! Cold cross-reference report construction, including retained DSO providers.
#![forbid(clippy::pub_use)]
use bald_dynamic::{DsoRefKind, SharedObject};
use bald_input_types::FileRef;
use std::collections::BTreeMap;
use std::io::Write;

type Uses = (Vec<Vec<u8>>, Vec<Vec<u8>>);
fn append(side: &mut Vec<Vec<u8>>, file: &[u8]) {
    if side.last().is_none_or(|old| old != file) {
        side.push(file.to_vec());
    }
}

/// Preserve input-symbol tracing and return cref bytes for the chosen sink.
#[cold]
pub fn render(
    files: &[FileRef],
    dsos: &[&SharedObject],
    trace: &[String],
    cref: bool,
    lld: bool,
    demangle: bool,
) -> Vec<u8> {
    let traced: rustc_hash::FxHashSet<&[u8]> = trace.iter().map(|s| s.as_bytes()).collect();
    let mut table: BTreeMap<Vec<u8>, Uses> = BTreeMap::new();
    for obj in files {
        for symbol in &obj.symbols[obj.first_global..] {
            let name = obj.sym_name(symbol);
            if name.is_empty() {
                continue;
            }
            let defines = !symbol.is_undef();
            if traced.contains(name) {
                let what = if defines { "definition of" } else { "reference to" };
                eprintln!("bald: {}: {what} {}", obj.name, String::from_utf8_lossy(name));
            }
            if cref {
                let entry = table.entry(name.to_vec()).or_default();
                let side = if defines { &mut entry.0 } else { &mut entry.1 };
                append(side, &bald_input_file_name::decode(obj.name));
            }
        }
    }
    if !cref {
        return Vec::new();
    }
    if lld {
        return lld_table(files, dsos, demangle);
    }
    // GNU's kept DSOs also reference other providers; LLD's table is rooted
    // in regular-input uses. DT_NEEDED records are filenames, not symbols.
    if !lld {
        for dso in dsos {
            let file = bald_input_file_name::decode(&dso.name);
            for reference in &dso.refs {
                if reference.kind != DsoRefKind::Needed {
                    append(&mut table.entry(reference.name.to_vec()).or_default().1, &file);
                }
            }
        }
    }
    for dso in dsos {
        let file = bald_input_file_name::decode(&dso.name);
        for (&name, &symbol) in &dso.defs {
            let version_node =
                !lld && symbol.is_absolute() && symbol.version == Some(name) && symbol.value == 0 && symbol.size == 0;
            if !table.contains_key(name) && !version_node {
                continue;
            }
            let entry = table.entry(name.to_vec()).or_default();
            if !lld || entry.0.is_empty() {
                append(&mut entry.0, &file);
            }
            if lld || version_node {
                continue;
            }
            let Some(version) = symbol.version else {
                continue;
            };
            let base = name.split(|&byte| byte == b'@').next().unwrap();
            if dso.definition(base).is_some_and(|default| std::ptr::eq(*default, symbol)) {
                // GNU exposes both spellings of a selected default version.
                // Unreferenced exports and compat-only definitions add none.
                for alias in [[base, b"@", version].concat(), [base, b"@@", version].concat()] {
                    append(&mut table.entry(alias).or_default().0, &file);
                }
            }
        }
    }
    let mut out = b"\nCross Reference Table\n\nSymbol                                            File\n".to_vec();
    for (name, (definitions, references)) in table {
        let mut first = true;
        for file in definitions.iter().chain(&references) {
            if first {
                let demangled = demangle
                    .then(|| if lld { bald_demangle::llvm(&name) } else { bald_demangle::gnu(&name) })
                    .flatten();
                let display = demangled.as_ref().map_or(name.as_slice(), |s| s.as_bytes());
                out.extend_from_slice(display);
                out.resize(out.len() + 50usize.saturating_sub(display.len()), b' ');
                first = false;
            } else {
                out.extend_from_slice(&[b' '; 50]);
            }
            out.extend_from_slice(file);
            let _ = writeln!(out);
        }
    }
    out
}

/// lld's table: symbols in the order the objects name them, each with its
/// definer and then every other object naming it; only definitions that
/// stay global (not hidden or internal), or shared ones.
fn lld_table(files: &[FileRef], dsos: &[&SharedObject], demangle: bool) -> Vec<u8> {
    let mut definers: rustc_hash::FxHashMap<&[u8], (usize, bool)> = rustc_hash::FxHashMap::default();
    let mut local: rustc_hash::FxHashSet<&[u8]> = rustc_hash::FxHashSet::default();
    for (index, obj) in files.iter().enumerate() {
        for symbol in &obj.symbols[obj.first_global..] {
            let name = obj.sym_name(symbol);
            if matches!(symbol.st_other & 3, 1 | 2) {
                local.insert(name);
            }
            if !symbol.is_undef() {
                let strong = symbol.binding() != bald_elf_types::STB_WEAK;
                let definer = definers.entry(name).or_insert((index, strong));
                if strong && !definer.1 {
                    *definer = (index, true);
                }
            }
        }
    }
    let mut order: Vec<(&[u8], Vec<Vec<u8>>)> = Vec::new();
    let mut at: rustc_hash::FxHashMap<&[u8], usize> = rustc_hash::FxHashMap::default();
    for obj in files {
        for symbol in &obj.symbols[obj.first_global..] {
            let name = obj.sym_name(symbol);
            if name.is_empty() || local.contains(name) {
                continue;
            }
            let file = bald_input_file_name::decode(obj.name);
            let index = match at.get(name) {
                Some(&index) => index,
                None => {
                    let definer = match definers.get(name) {
                        Some(&(definer, _)) => bald_input_file_name::decode(files[definer].name),
                        None => match dsos.iter().find(|dso| dso.definition(name).is_some()) {
                            Some(dso) => bald_input_file_name::decode(&dso.name),
                            None => continue,
                        },
                    };
                    at.insert(name, order.len());
                    order.push((name, vec![definer.to_vec()]));
                    order.len() - 1
                }
            };
            let listed = &mut order[index].1;
            if !listed.iter().any(|seen| *seen == *file) {
                listed.push(file.to_vec());
            }
        }
    }
    let mut out = b"\nCross Reference Table\n\nSymbol                                            File\n".to_vec();
    for (name, listed) in order {
        for (row, file) in listed.iter().enumerate() {
            if row == 0 {
                let demangled = demangle.then(|| bald_demangle::llvm(name)).flatten();
                let display = demangled.as_ref().map_or(name, |s| s.as_bytes());
                out.extend_from_slice(display);
                out.resize(out.len() + 50usize.saturating_sub(display.len()), b' ');
            } else {
                out.extend_from_slice(&[b' '; 50]);
            }
            out.extend_from_slice(file);
            let _ = writeln!(out);
        }
    }
    out
}
