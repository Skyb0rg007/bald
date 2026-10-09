//! MSVC/LLD-link spellings. Recognize known switches without stealing Unix paths.
use anyhow::{Result, bail};
use bald_args_state::ParseState;

pub fn handle(arg: &str, state: &mut ParseState<'_>) -> Result<bool> {
    if matches!(arg, "--rsp-quoting=windows" | "--rsp-quoting=posix") {
        return Ok(true);
    }
    if !arg.starts_with(['/', '-']) || arg.starts_with("--") {
        return Ok(false);
    }
    let (key, value) = arg[1..]
        .split_once(':')
        .map_or((&arg[1..], None), |(k, v)| (k, Some(v)));
    // GNU ld, ld.lld and ld64 spell these names with one dash too (`-map
    // FILE`, `-demangle`, `-entry SYM`, ...). Outside an lld-link invocation
    // a dash takes them only with an lld-link `:value`.
    if arg.starts_with('-')
        && value.is_none()
        && !crate::slash::program_is_lld_link()
        && SHARED_NAMES.contains(&key.to_ascii_lowercase().as_str())
    {
        return Ok(false);
    }
    let required = || -> Result<&str> {
        value
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("{arg} requires a value"))
    };
    let no_value = || -> Result<()> {
        if value.is_some() {
            bail!("unexpected value for {arg}");
        }
        Ok(())
    };
    match key.to_ascii_lowercase().as_str() {
        "out" => state.common.output = required()?.into(),
        "entry" => state.common.entry = required()?.into(),
        "dll" => {
            no_value()?;
            state.common.shared = true;
        }
        "libpath" => state.input.lib_dirs.push(required()?.into()),
        "implib" => state.pe.out_implib = Some(required()?.into()),
        "pdb" => state.pe.pdb = Some(required()?.into()),
        // GNU `-Map FILE` and ld64 `-map FILE` are not `/MAP` (see
        // SHARED_NAMES). `/MAP` writes the `/LLDMAP` format: link.exe's /MAP format (which
        // lld-link writes for it) is not implemented.
        "lldmap" | "map" => {
            let path = value.map_or_else(std::path::PathBuf::new, Into::into);
            if key.eq_ignore_ascii_case("map") {
                state.pe.map = Some(path);
            } else {
                state.pe.lld_map = Some(path);
            }
        }
        "pdbaltpath" => state.pe.pdb_alt_path = Some(required()?.into()),
        "pdbsourcepath" => state.pe.pdb_source_path = Some(required()?.into()),
        "pdbpagesize" => {
            let size = number(required()?)?;
            if !matches!(size, 512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768) {
                bail!("invalid PDB page size: {size}");
            }
            state.pe.pdb_page_size = Some(size as u32);
        }
        "machine" => {
            state.pe.machine = Some(match required()?.to_ascii_lowercase().as_str() {
                "x64" | "amd64" => 0x8664,
                "arm64" => 0xaa64,
                "x86" | "i386" => 0x14c,
                other => bail!("unsupported PE machine: {other}"),
            })
        }
        "subsystem" => {
            let value = required()?;
            let (name, version) = value
                .split_once(',')
                .map_or((value, None), |(a, b)| (a, Some(b)));
            // lld-link's names; DEFAULT leaves the subsystem to inference.
            let lower = name.to_ascii_lowercase();
            if !SUBSYSTEMS.contains(&lower.as_str()) {
                bail!("unknown subsystem: {name}");
            }
            state.pe.subsystem = (lower != "default").then_some(lower);
            if let Some(version) = version {
                state.pe.subsystem_version = version_pair(version)?;
            }
        }
        "osversion" => state.pe.os_version = version_pair(required()?)?,
        "version" => state.pe.image_version = version_pair(required()?)?,
        "base" => state.common.image_base = Some(number(required()?)?),
        "stack" | "heap" => {
            let value = required()?;
            let (reserve, commit) = value
                .split_once(',')
                .map_or((value, None), |(a, b)| (a, Some(b)));
            let reserve = number(reserve)?;
            let commit = commit.map(number).transpose()?;
            if key.eq_ignore_ascii_case("stack") {
                state.pe.stack_reserve = reserve;
                if let Some(commit) = commit {
                    state.pe.stack_commit = commit;
                }
            } else {
                state.pe.heap_reserve = reserve;
                if let Some(commit) = commit {
                    state.pe.heap_commit = commit;
                }
            }
        }
        "timestamp" => {
            state.pe.timestamp = u32::try_from(number(required()?)?)?;
            state.pe.repro = false;
        }
        "include" | "alternatename" | "defaultlib" | "section" | "merge" => {
            state
                .pe
                .directives
                .push(format!("/{}:{}", key.to_ascii_lowercase(), required()?));
        }
        "nodefaultlib" | "disallowlib" => {
            if let Some(name) = value {
                if name.is_empty() {
                    bail!("empty library name in {arg}");
                }
                state.pe.directives.push(format!("/nodefaultlib:{name}"));
            } else {
                state.pe.no_default_libraries = true;
            }
        }
        "debug" => {
            let value = value.unwrap_or("full");
            if value.eq_ignore_ascii_case("none") {
                state.pe.debug = false;
                state.pe.pdb = None;
            } else if matches!(value.to_ascii_lowercase().as_str(), "full" | "ghash") {
                state.pe.debug = true;
            } else if value.eq_ignore_ascii_case("dwarf") {
                state.pe.debug_dwarf = true;
            } else {
                bail!("unsupported PE debug mode: {value}");
            }
        }
        "wx" => state.common.fatal_warnings = boolean(value)?,
        "largeaddressaware" => state.pe.large_address_aware = Some(boolean(value)?),
        "cetcompat" => state.pe.cet_compat = boolean(value)?,
        "guard" => {
            for mode in required()?.to_ascii_lowercase().split(',') {
                match mode {
                    "cf" | "longjmp" => {
                        state.pe.guard_cf = true;
                        state.pe.guard_longjmp = true;
                    }
                    "ehcont" => {
                        state.pe.guard_cf = true;
                        state.pe.guard_ehcont = true;
                    }
                    "nolongjmp" => state.pe.guard_longjmp = false,
                    "noehcont" => state.pe.guard_ehcont = false,
                    "no" => {
                        state.pe.guard_cf = false;
                        state.pe.guard_longjmp = false;
                        state.pe.guard_ehcont = false;
                    }
                    _ => bail!("unsupported guard mode: {arg}"),
                }
            }
        }
        "delayload" => state.pe.delay_load.push(required()?.into()),
        "natvis" => state.pe.natvis.push(required()?.into()),
        "manifest" => match value.map(str::to_ascii_lowercase).as_deref() {
            None => {
                state.pe.manifest_side_by_side = true;
                state.pe.manifest_embed = false;
            }
            Some("embed") => {
                state.pe.manifest_embed = true;
                state.pe.manifest_side_by_side = false;
                state.pe.manifest_id = None;
            }
            Some("no") => {
                state.pe.manifest_embed = false;
                state.pe.manifest_side_by_side = false;
            }
            Some(mode) if mode.starts_with("embed,id=") => {
                let id = mode[9..].parse::<u16>()?;
                state.pe.manifest_embed = true;
                state.pe.manifest_side_by_side = false;
                state.pe.manifest_id = Some(id);
            }
            _ => bail!("unsupported manifest output mode: {arg}"),
        },
        "manifestfile" => state.pe.manifest_file = Some(required()?.into()),
        "manifestdependency" => state.pe.manifest_dependencies.push(required()?.to_owned()),
        "manifestinput" => state.pe.manifest_inputs.push(required()?.into()),
        "manifestuac" => state
            .pe
            .set_manifest_uac(required()?)
            .map_err(|option| anyhow::anyhow!("/MANIFESTUAC: invalid option {option}"))?,
        // lld-link takes these and does nothing more with them.
        "delay" | "verbose" => {}
        "lldignoreenv" => {
            no_value()?;
            state.pe.ignore_env = true;
        }
        "noentry" => {
            no_value()?;
            state.pe.no_entry = true;
        }
        "demangle" => {
            state.pe.demangle = match value.map(str::to_ascii_lowercase).as_deref() {
                None => true,
                Some("no") => false,
                Some(other) => bail!("invalid /demangle value: {other}"),
            };
        }
        "profile" => {
            no_value()?;
            state.pe.profile = true;
        }
        "incremental" => state.elf_link.incremental = boolean(value)?,
        // These select existing invariants: relocatable images,
        // non-tail-merged sections, and deterministic input section ordering.
        "fixed" => state.pe.fixed = boolean(value)?,
        "safeseh" => state.pe.safe_seh = Some(boolean(value)?),
        "noseh" => {
            no_value()?;
            state.pe.no_seh = true;
        }
        "nxcompat" => state.pe.nx_compat = boolean(value)?,
        "dynamicbase" => state.pe.dynamic_base = Some(boolean(value)?),
        "align" => state.pe.section_alignment = u32::try_from(number(required()?)?)?,
        "filealign" => state.pe.file_alignment = u32::try_from(number(required()?)?)?,

        "call-graph-ordering-file" => bald_args_parse_c::optimization::call_graph_file(
            required()?,
            &mut state.common,
            &mut state.optimization,
        )?,
        "call-graph-profile-sort" => state.optimization.call_graph_profile_sort = boolean(value)?,
        "nologo" => no_value()?,
        // A read-ahead hint: Bald's input loading needs none.
        "prefetch-inputs" if value.is_none_or(|value| value.eq_ignore_ascii_case("no")) => {}
        "ignore" => {
            for warning in required()?.split(',') {
                // These MSVC advisories have no corresponding Bald warning.
                // Suppression does not downgrade malformed/missing debug inputs
                // or unresolved imports, which remain errors in the PE driver.
                if !matches!(warning, "4049" | "4099" | "4199" | "4217" | "4221") {
                    bail!("unknown PE warning number: {warning}");
                }
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// lld-link option names that GNU ld, ld.lld or ld64 also take with one dash.
const SHARED_NAMES: &[&str] = &[
    "call-graph-ordering-file",
    "call-graph-profile-sort",
    "delayload",
    "demangle",
    "dll",
    "dynamicbase",
    "entry",
    "heap",
    "lldmap",
    "map",
    "nxcompat",
    "pdb",
    "stack",
    "subsystem",
    "verbose",
    "version",
];

/// The `/SUBSYSTEM` names lld-link accepts.
const SUBSYSTEMS: &[&str] = &[
    "boot_application",
    "console",
    "default",
    "efi_application",
    "efi_boot_service_driver",
    "efi_rom",
    "efi_runtime_driver",
    "native",
    "posix",
    "windows",
    "windowsce",
    "xbox",
];

fn boolean(value: Option<&str>) -> Result<bool> {
    match value.unwrap_or("yes").to_ascii_lowercase().as_str() {
        "yes" => Ok(true),
        "no" => Ok(false),
        value => bail!("expected YES or NO, got {value}"),
    }
}

pub(crate) fn number(value: &str) -> Result<u64> {
    Ok(
        if let Some(hex) = value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16)?
        } else {
            value.parse()?
        },
    )
}

fn version_pair(value: &str) -> Result<(u16, u16)> {
    let (major, minor) = value.split_once('.').unwrap_or((value, "0"));
    Ok((major.parse()?, minor.parse()?))
}
