use super::{
    ParseState, PathBuf, Result, bail, parse_pe_alignment, parse_pe_size_pair, parse_pe_u16,
};

pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    state: &mut ParseState<'arg>,
) -> Result<bool> {
    let mut next = |flag: &str| -> Result<&'arg str> {
        argv.next()
            .ok_or_else(|| anyhow::anyhow!("{flag} requires an argument"))
    };
    match arg {
        // ---- PE/COFF options.
        "--stack" => {
            let (reserve, commit) = parse_pe_size_pair(next(arg)?, "--stack")?;
            state.pe.stack_reserve = reserve;
            if let Some(commit) = commit {
                state.pe.stack_commit = commit;
            }
        }
        s if s.starts_with("--stack=") => {
            let (reserve, commit) = parse_pe_size_pair(&s["--stack=".len()..], "--stack")?;
            state.pe.stack_reserve = reserve;
            if let Some(commit) = commit {
                state.pe.stack_commit = commit;
            }
        }
        "--heap" => {
            let (reserve, commit) = parse_pe_size_pair(next(arg)?, "--heap")?;
            state.pe.heap_reserve = reserve;
            if let Some(commit) = commit {
                state.pe.heap_commit = commit;
            }
        }
        s if s.starts_with("--heap=") => {
            let (reserve, commit) = parse_pe_size_pair(&s["--heap=".len()..], "--heap")?;
            state.pe.heap_reserve = reserve;
            if let Some(commit) = commit {
                state.pe.heap_commit = commit;
            }
        }
        "--file-alignment" => {
            state.pe.file_alignment = parse_pe_alignment(next(arg)?, "--file-alignment")?;
        }
        s if s.starts_with("--file-alignment=") => {
            state.pe.file_alignment =
                parse_pe_alignment(&s["--file-alignment=".len()..], "--file-alignment")?;
        }
        "--section-alignment" => {
            state.pe.section_alignment = parse_pe_alignment(next(arg)?, "--section-alignment")?;
        }
        s if s.starts_with("--section-alignment=") => {
            state.pe.section_alignment =
                parse_pe_alignment(&s["--section-alignment=".len()..], "--section-alignment")?;
        }
        "--major-os-version" => {
            state.pe.os_version.0 = parse_pe_u16(next(arg)?, "--major-os-version")?;
        }
        "--minor-os-version" => {
            state.pe.os_version.1 = parse_pe_u16(next(arg)?, "--minor-os-version")?;
        }
        "--major-image-version" => {
            state.pe.image_version.0 = parse_pe_u16(next(arg)?, "--major-image-version")?;
        }
        "--minor-image-version" => {
            state.pe.image_version.1 = parse_pe_u16(next(arg)?, "--minor-image-version")?;
        }
        "--major-subsystem-version" => {
            state.pe.subsystem_version.0 = parse_pe_u16(next(arg)?, "--major-subsystem-version")?;
        }
        "--minor-subsystem-version" => {
            state.pe.subsystem_version.1 = parse_pe_u16(next(arg)?, "--minor-subsystem-version")?;
        }
        s if s.starts_with("--major-os-version=") => {
            state.pe.os_version.0 =
                parse_pe_u16(&s["--major-os-version=".len()..], "--major-os-version")?;
        }
        s if s.starts_with("--minor-os-version=") => {
            state.pe.os_version.1 =
                parse_pe_u16(&s["--minor-os-version=".len()..], "--minor-os-version")?;
        }
        s if s.starts_with("--major-image-version=") => {
            state.pe.image_version.0 = parse_pe_u16(
                &s["--major-image-version=".len()..],
                "--major-image-version",
            )?;
        }
        s if s.starts_with("--minor-image-version=") => {
            state.pe.image_version.1 = parse_pe_u16(
                &s["--minor-image-version=".len()..],
                "--minor-image-version",
            )?;
        }
        s if s.starts_with("--major-subsystem-version=") => {
            state.pe.subsystem_version.0 = parse_pe_u16(
                &s["--major-subsystem-version=".len()..],
                "--major-subsystem-version",
            )?;
        }
        s if s.starts_with("--minor-subsystem-version=") => {
            state.pe.subsystem_version.1 = parse_pe_u16(
                &s["--minor-subsystem-version=".len()..],
                "--minor-subsystem-version",
            )?;
        }
        "--pdb" => state.pe.pdb = Some(PathBuf::from(next("--pdb")?)),
        s if s.starts_with("--pdb=") => {
            let path = &s["--pdb=".len()..];
            if path.is_empty() {
                bail!("--pdb: missing output path");
            }
            state.pe.pdb = Some(PathBuf::from(path));
        }
        "--out-implib" => state.pe.out_implib = Some(PathBuf::from(next("--out-implib")?)),
        s if s.starts_with("--out-implib=") => {
            let path = &s["--out-implib=".len()..];
            if path.is_empty() {
                bail!("--out-implib: missing output path");
            }
            state.pe.out_implib = Some(PathBuf::from(path));
        }
        "--output-def" => state.pe.output_def = Some(PathBuf::from(next("--output-def")?)),
        s if s.starts_with("--output-def=") => {
            let path = &s["--output-def=".len()..];
            if path.is_empty() {
                bail!("--output-def: missing output path");
            }
            state.pe.output_def = Some(PathBuf::from(path));
        }
        "--export-all-symbols" => state.pe.export_all_symbols = true,
        "--exclude-all-symbols" => state.pe.export_all_symbols = false,
        "--export" => {
            let value = next("--export")?;
            if value.is_empty() {
                bail!("--export: missing export specification");
            }
            state.pe.exports.push(value.to_string());
        }
        s if s.starts_with("--export=") => {
            let value = &s["--export=".len()..];
            if value.is_empty() {
                bail!("--export: missing export specification");
            }
            state.pe.exports.push(value.to_string());
        }
        "--large-address-aware" => state.pe.large_address_aware = true,
        "--disable-large-address-aware" => state.pe.large_address_aware = false,
        //
        // Remaining MinGW compatibility behaviors: automatic imports,
        // pseudo-relocations, export renaming/filtering, and other niche
        // output controls. Each would change the file bald writes, so
        // each is refused by name rather than ignored.
        "--add-stdcall-alias"
        | "--base_file"
        | "--compat-implib"
        | "--disable-auto-image-base"
        | "--disable-auto-import"
        | "--disable-long-section-names"
        | "--disable-reloc-section"
        | "--disable-runtime-pseudo-reloc"
        | "--disable-stdcall-fixup"
        | "--dll-search-prefix"
        | "--enable-auto-image-base"
        | "--enable-auto-import"
        | "--enable-extra-pe-debug"
        | "--enable-extra-pep-debug"
        | "--enable-long-section-names"
        | "--enable-reloc-section"
        | "--enable-runtime-pseudo-reloc"
        | "--enable-stdcall-fixup"
        | "--exclude-modules-for-implib"
        | "--exclude-symbols"
        | "--force-exe-suffix"
        | "--kill-at"
        | "--thumb-entry"
        | "--warn-duplicate-exports" => bail!("{arg} is not implemented by bald's PE/COFF backend"),
        _ => return Ok(false),
    }
    Ok(true)
}
