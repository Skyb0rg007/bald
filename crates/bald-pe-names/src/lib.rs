pub mod names;

/// GNU PE diagnostics strip i386's platform prefix before demangling.
pub fn diagnostic_symbol(name: &[u8], i386: bool, demangle: bool) -> std::borrow::Cow<'_, str> {
    if !demangle {
        return String::from_utf8_lossy(name);
    }
    let abi = if i386 { name.strip_prefix(b"_").unwrap_or(name) } else { name };
    bald_demangle::gnu(abi).map(std::borrow::Cow::Owned).unwrap_or_else(|| String::from_utf8_lossy(name))
}
