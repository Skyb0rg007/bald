//! lld-link's MinGW-only options, which lld's MinGW driver passes for GNU
//! ld's (`--kill-at` becomes `-kill-at`, `--wrap=sym` `-wrap:sym`). Each
//! sets what the GNU spelling sets. With a dash they are taken once the
//! command line is an lld-link one (bald runs as `lld-link`, or
//! `-lldmingw` came first), so `-lld-allow-duplicate-weak` is not
//! `-l ld-allow-duplicate-weak`.
use anyhow::{Result, bail};
use bald_args_state::ParseState;

pub fn handle(arg: &str, state: &mut ParseState<'_>, program_is_lld_link: bool) -> Result<bool> {
    let slash = arg.starts_with('/');
    let dash = arg.starts_with('-') && !arg.starts_with("--");
    if !slash && !(dash && (program_is_lld_link || state.pe.lld_mingw)) {
        return Ok(false);
    }
    let (key, value) = arg[1..]
        .split_once(':')
        .map_or((&arg[1..], None), |(k, v)| (k, Some(v)));
    // `/FLAG` or `/FLAG:NO`, as lld-link's boolean options take them.
    let flag = || -> Result<bool> {
        match value.map(str::to_ascii_lowercase).as_deref() {
            None => Ok(true),
            Some("no") => Ok(false),
            Some(_) => bail!(
                "{arg}: expected {} or {}:NO",
                &arg[..1 + key.len()],
                &arg[..1 + key.len()]
            ),
        }
    };
    let no_value = || -> Result<()> {
        if value.is_some() {
            bail!("unexpected value for {arg}");
        }
        Ok(())
    };
    let required = || -> Result<&str> {
        value
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("{arg} requires a value"))
    };
    let pe = &mut state.pe;
    match key.to_ascii_lowercase().as_str() {
        "auto-import" => {
            pe.auto_import = flag()?;
            pe.auto_import_disabled = !pe.auto_import;
        }
        "runtime-pseudo-reloc" => pe.runtime_pseudo_reloc = flag()?,
        // As GNU ld's --enable-stdcall-fixup, an explicit one is silent.
        "stdcall-fixup" => {
            pe.stdcall.fixup = flag()?;
            pe.stdcall.fixup_warnings &= !pe.stdcall.fixup;
        }
        "kill-at" => {
            no_value()?;
            pe.stdcall.kill_at = true;
        }
        "output-def" => {
            pe.output_def = Some(required()?.into());
            pe.lld_output_def = true;
        }
        "export-all-symbols" => {
            no_value()?;
            pe.export_all_symbols = true;
        }
        // Only the implicit export of everything: lld-link's
        // `-export-all-symbols` still exports all.
        "exclude-all-symbols" => {
            no_value()?;
            pe.exclude_all_symbols = true;
        }
        // Bald keeps the first of duplicate weak definitions in every PE
        // link, as lld-link does with this (MinGW's default).
        "lld-allow-duplicate-weak" => {
            if !flag()? {
                bail!("{arg}: refusing duplicate weak definitions is not supported by bald");
            }
        }
        "wrap" => state.elf_dynamic.wrap.push(required()?.to_owned()),
        _ => return Ok(false),
    }
    Ok(true)
}
