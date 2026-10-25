use super::{PathBuf, PeArgs, Result, bail, parse_pe_alignment, parse_pe_size_pair, parse_pe_u16};

pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    lld: bool,
    pe: &mut PeArgs,
) -> Result<bool> {
    let handled = handle_option(arg, argv, lld, pe)?;
    // Only LTO and --out-implib also belong to GNU ELF emulations.
    if handled
        && pe.gnu_pe_option.is_none()
        && !arg.starts_with("--lto-")
        && !arg.starts_with("--out-implib")
    {
        pe.gnu_pe_option = Some(arg.split('=').next().unwrap_or(arg).to_owned());
    }
    Ok(handled)
}

fn handle_option<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    lld: bool,
    pe: &mut PeArgs,
) -> Result<bool> {
    if bald_args_pe_gnu::header_switch(arg, pe) {
        return Ok(true);
    }
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    {
        use bald_args_pe::explicit::{
            HEAP_RESERVE, IMAGE_MAJOR, IMAGE_MINOR, OS_MAJOR, OS_MINOR, STACK_RESERVE,
            SUBSYSTEM_MAJOR, SUBSYSTEM_MINOR,
        };
        pe.gnu_explicit |= match arg.split('=').next().unwrap_or(arg) {
            "--major-os-version" => OS_MAJOR,
            "--minor-os-version" => OS_MINOR,
            "--major-image-version" => IMAGE_MAJOR,
            "--minor-image-version" => IMAGE_MINOR,
            "--major-subsystem-version" => SUBSYSTEM_MAJOR,
            "--minor-subsystem-version" => SUBSYSTEM_MINOR,
            "--stack" => STACK_RESERVE,
            "--heap" => HEAP_RESERVE,
            _ => 0,
        };
    }
    match arg {
        "--appcontainer" if lld => pe.app_container = true,
        "--lto-cache-dir" => pe.lto_cache = Some(PathBuf::from(next(arg)?)),
        s if s.starts_with("--lto-cache-dir=") => pe.lto_cache = Some(PathBuf::from(&s[16..])),
        "--lto-library" => pe.lto_library = Some(PathBuf::from(next(arg)?)),
        s if s.starts_with("--lto-library=") => pe.lto_library = Some(PathBuf::from(&s[14..])),
        "--stack" => {
            let (reserve, commit) = parse_pe_size_pair(next(arg)?, "--stack")?;
            pe.stack_reserve = reserve;
            if let Some(commit) = commit {
                pe.stack_commit = commit;
            }
        }
        s if s.starts_with("--stack=") => {
            let (reserve, commit) = parse_pe_size_pair(&s["--stack=".len()..], "--stack")?;
            pe.stack_reserve = reserve;
            if let Some(commit) = commit {
                pe.stack_commit = commit;
            }
        }
        "--heap" => {
            let (reserve, commit) = parse_pe_size_pair(next(arg)?, "--heap")?;
            pe.heap_reserve = reserve;
            if let Some(commit) = commit {
                pe.heap_commit = commit;
            }
        }
        s if s.starts_with("--heap=") => {
            let (reserve, commit) = parse_pe_size_pair(&s["--heap=".len()..], "--heap")?;
            pe.heap_reserve = reserve;
            if let Some(commit) = commit {
                pe.heap_commit = commit;
            }
        }
        "--file-alignment" => {
            pe.file_alignment = parse_pe_alignment(next(arg)?, "--file-alignment")?;
        }
        s if s.starts_with("--file-alignment=") => {
            pe.file_alignment =
                parse_pe_alignment(&s["--file-alignment=".len()..], "--file-alignment")?;
        }
        "--section-alignment" => {
            pe.section_alignment = parse_pe_alignment(next(arg)?, "--section-alignment")?;
        }
        s if s.starts_with("--section-alignment=") => {
            pe.section_alignment =
                parse_pe_alignment(&s["--section-alignment=".len()..], "--section-alignment")?;
        }
        "--major-os-version" => {
            pe.os_version.0 = parse_pe_u16(next(arg)?, "--major-os-version")?;
        }
        "--minor-os-version" => {
            pe.os_version.1 = parse_pe_u16(next(arg)?, "--minor-os-version")?;
        }
        "--major-image-version" => {
            pe.image_version.0 = parse_pe_u16(next(arg)?, "--major-image-version")?;
        }
        "--minor-image-version" => {
            pe.image_version.1 = parse_pe_u16(next(arg)?, "--minor-image-version")?;
        }
        "--major-subsystem-version" => {
            pe.subsystem_version.0 = parse_pe_u16(next(arg)?, "--major-subsystem-version")?;
        }
        "--minor-subsystem-version" => {
            pe.subsystem_version.1 = parse_pe_u16(next(arg)?, "--minor-subsystem-version")?;
        }
        s if s.starts_with("--major-os-version=") => {
            pe.os_version.0 =
                parse_pe_u16(&s["--major-os-version=".len()..], "--major-os-version")?;
        }
        s if s.starts_with("--minor-os-version=") => {
            pe.os_version.1 =
                parse_pe_u16(&s["--minor-os-version=".len()..], "--minor-os-version")?;
        }
        s if s.starts_with("--major-image-version=") => {
            pe.image_version.0 = parse_pe_u16(
                &s["--major-image-version=".len()..],
                "--major-image-version",
            )?;
        }
        s if s.starts_with("--minor-image-version=") => {
            pe.image_version.1 = parse_pe_u16(
                &s["--minor-image-version=".len()..],
                "--minor-image-version",
            )?;
        }
        s if s.starts_with("--major-subsystem-version=") => {
            pe.subsystem_version.0 = parse_pe_u16(
                &s["--major-subsystem-version=".len()..],
                "--major-subsystem-version",
            )?;
        }
        s if s.starts_with("--minor-subsystem-version=") => {
            pe.subsystem_version.1 = parse_pe_u16(
                &s["--minor-subsystem-version=".len()..],
                "--minor-subsystem-version",
            )?;
        }
        "--pdb" => pe.pdb = Some(PathBuf::from(next("--pdb")?)),
        // An empty name: the output's, with `.pdb` (resolved at the end).
        s if s.starts_with("--pdb=") => pe.pdb = Some(PathBuf::from(&s["--pdb=".len()..])),
        "--base-file" => pe.base_file = Some(PathBuf::from(next(arg)?)),
        s if s.starts_with("--base-file=") => {
            pe.base_file = Some(PathBuf::from(&s["--base-file=".len()..]));
        }
        "--out-implib" => pe.out_implib = Some(PathBuf::from(next("--out-implib")?)),
        s if s.starts_with("--out-implib=") => {
            let path = &s["--out-implib=".len()..];
            if path.is_empty() {
                bail!("--out-implib: missing output path");
            }
            pe.out_implib = Some(PathBuf::from(path));
        }
        "--output-def" => pe.output_def = Some(PathBuf::from(next("--output-def")?)),
        s if s.starts_with("--output-def=") => {
            let path = &s["--output-def=".len()..];
            if path.is_empty() {
                bail!("--output-def: missing output path");
            }
            pe.output_def = Some(PathBuf::from(path));
        }
        s if s == "--exclude-symbols" || s.starts_with("--exclude-symbols=") => {
            let value = match s.strip_prefix("--exclude-symbols=") {
                Some(value) => value,
                None => next(s)?,
            };
            if value.is_empty() {
                bail!("--exclude-symbols: expected a symbol list");
            }
            pe.excluded_symbols.extend(
                value
                    .split([',', ':'])
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            );
        }
        "--export-all-symbols" => pe.export_all_symbols = true,
        "--kill-at" => pe.stdcall.kill_at = true,
        "--warn-duplicate-exports" => pe.stdcall.warn_duplicates = true,
        "--leading-underscore" => pe.leading_underscore = Some(true),
        "--no-leading-underscore" => pe.leading_underscore = Some(false),
        // GNU ld writes long section names into PE images by default.
        "--enable-long-section-names" | "--disable-long-section-names" => {
            pe.short_section_names = arg == "--disable-long-section-names";
        }
        "--add-stdcall-alias" => pe.stdcall.add_alias = true,
        "--enable-stdcall-fixup" => {
            pe.stdcall.fixup = true;
            pe.stdcall.fixup_warnings = false;
        }
        "--disable-stdcall-fixup" => pe.stdcall.fixup = false,
        "--exclude-all-symbols" => {
            pe.export_all_symbols &= lld;
            pe.exclude_all_symbols = true;
        }
        "--export" => {
            let value = next("--export")?;
            if value.is_empty() || value.starts_with('\0') {
                bail!("--export: missing export specification");
            }
            pe.exports.push(value.to_string());
        }
        s if s.starts_with("--export=") => {
            let value = &s["--export=".len()..];
            if value.is_empty() || value.starts_with('\0') {
                bail!("--export: missing export specification");
            }
            pe.exports.push(value.to_string());
        }
        "--large-address-aware" => pe.large_address_aware = Some(true),
        "--disable-large-address-aware" => pe.large_address_aware = Some(false),
        "--dll-search-prefix" => pe.dll_search_prefix = Some(next(arg)?.to_owned()),
        s if s.starts_with("--dll-search-prefix=") => {
            pe.dll_search_prefix = Some(s["--dll-search-prefix=".len()..].to_owned());
        }
        "--enable-auto-import" => pe.auto_import = true,
        "--disable-auto-import" => {
            pe.auto_import = false;
            pe.auto_import_disabled = true;
        }
        // Version 2, the list format the MinGW-w64 runtime reads, is the
        // only one written.
        "--enable-runtime-pseudo-reloc" | "--enable-runtime-pseudo-reloc-v2" => {
            pe.runtime_pseudo_reloc = true;
        }
        "--enable-runtime-pseudo-reloc-v1" => bail!(
            "--enable-runtime-pseudo-reloc-v1 is not supported: bald writes version 2 \
             pseudo-relocations only (--enable-runtime-pseudo-reloc-v2)"
        ),
        "--enable-auto-image-base" => pe.auto_image_base = true,
        "--disable-auto-image-base" => pe.auto_image_base = false,
        "--disable-runtime-pseudo-reloc" => pe.runtime_pseudo_reloc = false,
        //
        // Remaining MinGW compatibility behaviors: export renaming/filtering
        // and other niche
        // output controls. Each would change the file bald writes, so
        // each is refused by name rather than ignored.
        // GNU ld's long-format import libraries begin each DLL's lookup and
        // address lists with a null entry under this option. Bald's short
        // import members leave those lists to the client's linker, so
        // there is nothing to prefix.
        "--use-nul-prefixed-import-tables" => {}
        "--exclude-modules-for-implib" => {
            let modules = next(arg)?;
            pe.excluded_modules.extend(
                modules
                    .split([',', ':'])
                    .filter(|m| !m.is_empty())
                    .map(str::to_owned),
            );
        }
        s if s.starts_with("--exclude-modules-for-implib=") => pe.excluded_modules.extend(
            s["--exclude-modules-for-implib=".len()..]
                .split([',', ':'])
                .filter(|m| !m.is_empty())
                .map(str::to_owned),
        ),
        // `--compat-implib`'s `___imp_` names need GNU ld's long-format
        // import members (a weak alias does not pull a member in GNU ld).
        "--compat-implib"
        | "--enable-extra-pe-debug"
        | "--enable-extra-pep-debug"
        | "--force-exe-suffix"
        | "--thumb-entry" => bail!("{arg} is not implemented by bald's PE/COFF backend"),
        // GNU ld's PE `--help` spells `--base-file` so, but GNU ld itself
        // rejects this spelling as unrecognized; so does bald, by name.
        s if s.split('=').next() == Some("--base_file") => {
            bail!("{arg} is not an option: GNU ld documents it, but takes --base-file")
        }
        _ => return Ok(false),
    }
    Ok(true)
}
