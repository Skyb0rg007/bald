//! LLD option diagnostics shared by native and MinGW PE drivers.
use bald_args_pe::PeArgs;
use bald_coff::CoffObject;
/// Diagnostics lld-link emits even when the output otherwise links.
pub fn collect(objects: &[CoffObject<'_>], pe: &PeArgs, ld_lld: bool, warnings: &mut Vec<String>) {
    if !pe.lld_link && !ld_lld {
        return;
    }
    if let Some(map) = &pe.map
        && pe.map == pe.lld_map
    {
        warnings.push(format!(
            "/lldmap and /map have the same output file '{}'",
            map.display()
        ));
    }
    if pe.pdb.is_some()
        && let Some(path) = &pe.pdb_alt_path
    {
        let mut rest = path.as_str();
        while let Some(start) = rest.find('%') {
            rest = &rest[start + 1..];
            let Some(end) = rest.find('%') else {
                break;
            };
            let name = &rest[..end];
            if !matches!(name, "_PDB" | "_EXT") {
                warnings.push(format!(
                    "only %_PDB% and %_EXT% supported in /pdbaltpath:, keeping %{name}% as literal"
                ));
            }
            rest = &rest[end + 1..];
        }
    }
    if pe.section_alignment_given() && !pe.driver {
        warnings.push("/align specified without /driver; image may not run".into());
    }
    if pe.warn_incremental_ref() {
        warnings.push("ignoring '/incremental' because REF is enabled".into());
    }
    for directive in &pe.directives {
        let Some(value) = directive.strip_prefix("/aligncomm:") else {
            continue;
        };
        let Some((name, _)) = bald_pe_write_symbols::symbols::common_alignment(value.as_bytes())
        else {
            continue;
        };
        if !objects.iter().any(|object| {
            object.symbols.iter().any(|symbol| {
                object.symbol_name(symbol) == name
                    && (symbol.section_number != 0 || symbol.value != 0)
            })
        }) {
            warnings.push(format!(
                "/aligncomm symbol {} not found",
                String::from_utf8_lossy(name)
            ));
        }
    }
}
