/// The PDB path the CodeView debug record names: GNU ld's `pdb` as given;
/// lld-link's `pdb` made absolute without its `.` components, or its
/// `/PDBALTPATH` with `%_PDB%` (the PDB's file name) and `%_EXT%` (the
/// output's extension) expanded in any case, as parsePDBAltPath() does.
pub fn pdb_record_path(
    pdb: &std::path::Path,
    alt_path: Option<&str>,
    output: &std::path::Path,
    lld_link: bool,
) -> String {
    let Some(pattern) = alt_path else {
        if !lld_link {
            return pdb.to_string_lossy().rsplit(['/', '\\']).next().unwrap_or_default().to_owned();
        }
        return bald_input_file_name::of_path(&lld_absolute(pdb)).into_owned();
    };
    // Both separators end a Windows-style file name.
    let file_name = |path: &std::path::Path| {
        let path = path.to_string_lossy();
        path.rsplit(['/', '\\']).next().unwrap_or_default().to_owned()
    };
    let name = file_name(pdb);
    let output = file_name(output);
    let extension = output.rsplit_once('.').map_or("", |(_, extension)| extension);
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    // Each `%...%` fragment is a variable; an unknown one stays literal.
    while let Some((first, second)) =
        rest.find('%').and_then(|first| Some((first, first + 1 + rest[first + 1..].find('%')?)))
    {
        out.push_str(&rest[..first]);
        let var = &rest[first..=second];
        if var.eq_ignore_ascii_case("%_pdb%") {
            out.push_str(&name);
        } else if var.eq_ignore_ascii_case("%_ext%") {
            out.push_str(extension);
        } else {
            out.push_str(var);
        }
        rest = &rest[second + 1..];
    }
    out.push_str(rest);
    out
}

/// `pdb` made absolute as LLVM's `make_absolute` and `remove_dots` do: the
/// working directory is joined verbatim, and only a path with a `.` or `..`
/// component is rebuilt, with native separators, dropping `.` but keeping
/// `..`. `std::path::absolute` always rebuilds on Windows, which turned
/// lld-link's `sub/l.pdb` into `sub\l.pdb`.
fn lld_absolute(pdb: &std::path::Path) -> std::path::PathBuf {
    let dotted = pdb.to_string_lossy().split(['/', '\\']).any(|part| part == "." || part == "..");
    if cfg!(windows)
        && let Ok(cwd) = std::env::current_dir()
    {
        let joined = cwd.join(pdb);
        // lld-link keeps `..` (remove_dots without remove_dot_dot), which
        // Windows' std::path::absolute would resolve; components() drops `.`.
        return if dotted { joined.components().collect() } else { joined };
    }
    std::path::absolute(pdb).unwrap_or_else(|_| pdb.to_owned())
}

#[cfg(test)]
mod tests {
    use super::pdb_record_path;
    use std::path::Path;

    #[test]
    fn pdb_alt_paths_expand_as_lld_links() {
        let path = |alt| pdb_record_path(Path::new("out/x.pdb"), alt, Path::new("o/a.dll"), true);
        assert_eq!(path(Some("%_PDB%")), "x.pdb");
        assert_eq!(path(Some("s/%_Pdb%.%_ext%")), "s/x.pdb.dll");
        assert_eq!(path(Some("%X%%_pdb%%")), "%X%x.pdb%");
        let absolute = path(None);
        // Component-wise: Windows spells it `C:\...\out\x.pdb`.
        assert!(Path::new(&absolute).ends_with("out/x.pdb") && Path::new(&absolute).is_absolute(), "{absolute}");
        let dotted = pdb_record_path(Path::new("./out/./x.pdb"), None, Path::new("a.exe"), true);
        assert_eq!(Path::new(&dotted), Path::new(&absolute));
        let gnu = pdb_record_path(Path::new("./x.pdb"), None, Path::new("a.exe"), false);
        assert_eq!(gnu, "x.pdb");
    }
}
