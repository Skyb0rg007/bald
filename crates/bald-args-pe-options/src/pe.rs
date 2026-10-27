//! MSVC/LLD-link spellings. Recognize known switches without stealing Unix paths.
use anyhow::{Result, bail};
use bald_args_diagnostics::Diagnostics;
use bald_args_pe_values::{boolean, number, version_pair};
use bald_args_state::ParseState;

pub fn handle(
    arg: &str,
    state: &mut ParseState<'_>,
    diagnostics: &Diagnostics,
    program_is_lld_link: bool,
) -> Result<bool> {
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
        && !program_is_lld_link
        && matches!(
            key.to_ascii_lowercase().as_str(),
            "call-graph-ordering-file"
                | "call-graph-profile-sort"
                | "delayload"
                | "demangle"
                | "dll"
                | "dynamicbase"
                | "entry"
                | "heap"
                | "lldmap"
                | "map"
                | "nxcompat"
                | "pdb"
                | "stack"
                | "subsystem"
                | "verbose"
                | "version"
        )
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
        "lib" if program_is_lld_link => {
            bail!("lld-link /lib librarian mode is not supported; use llvm-lib");
        }
        "out" => state.common.output = required()?.into(),
        "entry" => {
            state.common.entry = required()?.into();
            state.common.entry_explicit = true;
        }
        "dll" => {
            no_value()?;
            state.common.shared = true;
        }
        "libpath" => state.input.lib_dirs.push(required()?.into()),
        "implib" => state.pe.out_implib = Some(required()?.into()),
        // lld-link: an empty `/pdb:` is the default name.
        "pdb" => {
            state.pe.pdb = Some(
                value
                    .ok_or_else(|| anyhow::anyhow!("{arg} requires a value"))?
                    .into(),
            );
        }
        // GNU `-Map FILE` and ld64 `-map FILE` are not `/MAP` (see
        // the shared names above).
        "mapinfo" if required()?.eq_ignore_ascii_case("exports") => state.pe.map_exports = true,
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
            let (name, version) = bald_args_pe_values::subsystem(required()?)?;
            // lld-link parses only the last `/subsystem`: an earlier
            // version does not survive a later bare name.
            state.pe.subsystem = name;
            state.pe.subsystem_version = version.unwrap_or((6, 0));
        }
        "osversion" => state.pe.os_version = version_pair(required()?)?,
        "version" => state.pe.image_version = version_pair(required()?)?,
        // `/BASE:address[,size]`: lld-link ignores the size.
        "base" => {
            let address = required()?.split(',').next().unwrap_or_default();
            state.common.image_base = Some(number(address)?);
        }
        "stack" | "heap" => {
            let (reserve, commit) = bald_args_pe_values::size_pair(required()?)?;
            let (reserve_field, commit_field) = if key.eq_ignore_ascii_case("stack") {
                (&mut state.pe.stack_reserve, &mut state.pe.stack_commit)
            } else {
                (&mut state.pe.heap_reserve, &mut state.pe.heap_commit)
            };
            // lld-link parses only the last `/stack` (`/heap`): an earlier
            // commit size does not survive a later bare reserve size.
            *reserve_field = reserve;
            *commit_field = commit.unwrap_or(0x1000);
        }
        "timestamp" => {
            state.pe.timestamp = u32::try_from(number(required()?)?)?;
            state.pe.repro = false;
        }
        "include" | "alternatename" | "defaultlib" | "section" | "merge" | "failifmismatch" => {
            state
                .pe
                .directives
                .push(format!("/{}:{}", key.to_ascii_lowercase(), required()?));
        }
        "nodefaultlib" | "disallowlib" => {
            // lld-link suppresses nothing for an empty name.
            if let Some(name) = value {
                if !name.is_empty() {
                    state.pe.directives.push(format!("/nodefaultlib:{name}"));
                }
            } else {
                state.pe.no_default_libraries = true;
            }
        }
        "debug" => bald_args_pe_values::debug(&mut state.pe, value, |message| {
            diagnostics.warn(format_args!("{message}"))
        })?,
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
        "call-graph-profile-sort" => {
            state.optimization.call_graph_profile_sort = if boolean(value)? {
                bald_call_graph_types::CallGraphProfileSort::Hfsort
            } else {
                bald_call_graph_types::CallGraphProfileSort::None
            }
        }
        "nologo" => no_value()?,
        // A read-ahead hint: Bald's input loading needs none.
        "prefetch-inputs" if value.is_none_or(|value| value.eq_ignore_ascii_case("no")) => {}
        "ignore" => {
            // 4217 silences Bald's LNK4217; it has no other of these warnings,
            // and errors (unusable debug inputs, unresolved imports) stay.
            // lld-link 23 takes any other value and ignores it.
            for warning in required()?.split(',') {
                state.pe.ignore_local_imports |= warning == "4217";
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}
