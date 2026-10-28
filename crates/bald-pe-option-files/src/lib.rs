//! The files PE options name, read for the link: lld-link's `/STUB` and
//! `/SECTIONLAYOUT`, and the objects GNU ld's `--exclude-modules-for-implib`
//! puts into the import library.
use anyhow::{Context, Result, ensure};

/// lld-link's `/STUB:file`, which must be a DOS program of 64 bytes or
/// more, as link.exe requires.
pub fn dos_stub(path: &std::path::Path) -> Result<Vec<u8>> {
    let stub = std::fs::read(path).with_context(|| format!("could not open {}", path.display()))?;
    ensure!(
        stub.len() >= 64,
        "/stub: stub must be greater than or equal to 64 bytes: {}",
        path.display()
    );
    ensure!(
        stub.starts_with(b"MZ"),
        "/stub: invalid DOS signature: {}",
        path.display()
    );
    Ok(stub)
}

/// The objects `--exclude-modules-for-implib` names, with their defined
/// external names, which the import library carries whole, as GNU ld does.
pub fn implib_modules<'a>(
    objects: &[bald_coff::CoffObject<'a>],
    modules: &[String],
) -> Vec<bald_pe_implib::ImplibModule<'a>> {
    let filter = bald_pe_auto_export::filter::AutoExportFilter {
        raw_symbols: None,
        modules,
        ..Default::default()
    };
    (objects.iter())
        .filter(|object| !modules.is_empty() && filter.module(&object.name))
        .map(|object| {
            let member = (object.name.strip_suffix(')'))
                .and_then(|inner| inner.rsplit_once('(').map(|(_, member)| member))
                .unwrap_or(&object.name);
            let defined = (object.symbols.iter())
                .filter(|symbol| {
                    symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                        && symbol.section_number != 0
                })
                .map(|symbol| object.symbol_name(symbol).to_vec())
                .collect();
            (member.to_owned(), object.data, defined)
        })
        .collect()
}

/// lld-link's `/SECTIONLAYOUT:file`: a section name per line (the first
/// word; blank lines skipped), each once, with lld-link's warning for a
/// repeated one.
pub fn section_layout(path: &std::path::Path, warnings: &mut Vec<String>) -> Result<Vec<Vec<u8>>> {
    let text = std::fs::read(path).with_context(|| format!("could not open {}", path.display()))?;
    let mut names: Vec<Vec<u8>> = Vec::new();
    let mut offset = 0;
    for end in memchr::memchr_iter(b'\n', &text).chain(std::iter::once(text.len())) {
        let line = &text[offset..end];
        offset = end + 1;
        // LLVM trims only its six ASCII whitespace bytes. Unicode whitespace
        // and invalid UTF-8 remain part of the exact output-section identity.
        let space = |byte: &u8| matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c);
        let start = line
            .iter()
            .position(|byte| !space(byte))
            .unwrap_or(line.len());
        let end = line
            .iter()
            .rposition(|byte| !space(byte))
            .map_or(start, |i| i + 1);
        let line = &line[start..end];
        if line.is_empty() {
            continue;
        }
        // An internal literal space starts a suffix; an internal tab does not.
        let name = line[..memchr::memchr(b' ', line).unwrap_or(line.len())].to_vec();
        if names.contains(&name) {
            warnings.push(format!(
                "duplicate section '{}' in section layout file, ignoring",
                String::from_utf8_lossy(&name)
            ));
            continue;
        }
        names.push(name);
    }
    Ok(names)
}
