//! lld-link options beyond the core set in `pe`: header flags, link-behaviour
//! switches, toolchain search paths, and the options Bald refuses by name.
//!
//! Options whose names GNU linkers also spell with one dash (`-build-id`,
//! `-start-lib`, `-reproduce`, ...) are taken with a dash only when Bald runs
//! as `lld-link`; otherwise a dash leaves them to the GNU parser.
use anyhow::{Result, bail};
use bald_args_common::{Input, InputKind};
use bald_args_diagnostics::Diagnostics;
use bald_args_state::ParseState;
use std::path::PathBuf;

/// What `handle` learnt that only the end of the command line can apply.
#[derive(Default)]
pub struct Pending {
    pub in_lib: bool,
    pub win_sysroot: Option<String>,
    pub vc_tools_dir: Option<String>,
    pub vc_tools_version: Option<String>,
    pub win_sdk_dir: Option<String>,
    pub win_sdk_version: Option<String>,
    pub dia_sdk_dir: Option<String>,
    pub link_repro: bool,
}

pub fn handle<'arg>(
    arg: &'arg str,
    state: &mut ParseState<'arg>,
    diagnostics: &Diagnostics,
    pending: &mut Pending,
    program_is_lld_link: bool,
) -> Result<bool> {
    let slash = arg.starts_with('/');
    if !slash && !(arg.starts_with('-') && !arg.starts_with("--") && program_is_lld_link) {
        return Ok(false);
    }
    let (key, value) = arg[1..]
        .split_once(':')
        .map_or((&arg[1..], None), |(k, v)| (k, Some(v)));
    let lower = key.to_ascii_lowercase();
    let value_lower = value.map(str::to_ascii_lowercase);
    let required = || -> Result<&'arg str> {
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
    // `/FLAG` or `/FLAG:NO`, as lld-link's boolean options take them.
    let flag = || -> Result<bool> {
        match value_lower.as_deref() {
            None => Ok(true),
            Some("no") => Ok(false),
            Some(_) => bail!(
                "{arg}: expected {} or {}:NO",
                &arg[..1 + key.len()],
                &arg[..1 + key.len()]
            ),
        }
    };
    let pe = &mut state.pe;
    match lower.as_str() {
        "tsaware" => pe.terminal_server_aware = Some(flag()?),
        "highentropyva" => pe.high_entropy_va = flag()?,
        "allowbind" => pe.allow_bind = flag()?,
        "allowisolation" => pe.allow_isolation = flag()?,
        "appcontainer" => pe.app_container = flag()?,
        "integritycheck" => pe.integrity_check = flag()?,
        "swaprun" => {
            for kind in required()?.split(',') {
                match kind.to_ascii_lowercase().as_str() {
                    "cd" => pe.swaprun_cd = true,
                    "net" => pe.swaprun_net = true,
                    "" => bail!("/swaprun: missing argument"),
                    other => bail!("/swaprun: invalid argument: {other}"),
                }
            }
        }
        "driver" => {
            pe.driver = true;
            match value_lower.as_deref() {
                None => {}
                Some("wdm") => pe.driver_wdm = true,
                Some("uponly") => pe.driver_uponly = true,
                Some("uponly,wdm" | "wdm,uponly") => {
                    pe.driver_wdm = true;
                    pe.driver_uponly = true;
                }
                Some(_) => bail!("{arg}: expected /DRIVER, /DRIVER:WDM or /DRIVER:UPONLY"),
            }
        }
        "release" => {
            no_value()?;
            pe.release = true;
        }
        "brepro" => {
            no_value()?;
            pe.repro = true;
            pe.timestamp = 0;
        }
        "functionpadmin" => {
            pe.function_pad_min = Some(match value {
                // The machine's default, resolved once the machine is known.
                None | Some("") => u32::MAX,
                Some(text) => match bald_args_pe_values::number(text)
                    .ok()
                    .and_then(|n| u32::try_from(n).ok())
                {
                    Some(n) => n,
                    None => bail!("/functionpadmin: invalid argument: {text}"),
                },
            })
        }
        "dependentloadflag" => {
            let text = value.unwrap_or("");
            let parsed = bald_args_pe_values::number(text)
                .ok()
                .and_then(|n| u16::try_from(n).ok());
            match parsed {
                Some(n) => pe.dependent_load_flags = Some(n),
                None => bail!("/dependentloadflag: invalid argument: {text}"),
            }
        }
        "hotpatchcompatible" => set_ex(pe, 0x80, flag()?),
        "cetcompatstrict" => set_ex(pe, 0x2, flag()?),
        "cetipvalidationrelaxed" => set_ex(pe, 0x4, flag()?),
        "cetdynamicapisinproc" => set_ex(pe, 0x8, flag()?),
        // lld-link writes no Rich header either way.
        "emittoolversioninfo" => {
            flag()?;
        }
        "force" => match value_lower.as_deref() {
            None => {
                pe.force_unresolved = true;
                pe.force_multiple = true;
                pe.force_multiple_res = true;
            }
            Some("unresolved") => pe.force_unresolved = true,
            Some("multiple") => pe.force_multiple = true,
            Some("multipleres") => pe.force_multiple_res = true,
            Some(_) => bail!(
                "{arg}: expected /FORCE, /FORCE:UNRESOLVED, /FORCE:MULTIPLE or /FORCE:MULTIPLERES"
            ),
        },
        "wholearchive" => match value {
            None => pe.whole_archive_all = true,
            Some("") => bail!("{arg} requires a value"),
            Some(path) => state.input.inputs.push(Input {
                kind: InputKind::File(path.into()),
                direct: true,
                script_applied: false,
                as_needed: false,
                copy_needed: false,
                weak: false,
                whole_archive: true,
                link_static: false,
                binary: false,
                lazy: pending.in_lib,
                group: 0,
            }),
        },
        "order" => {
            let value = required()?;
            let Some(path) = value.strip_prefix('@') else {
                bail!("malformed /order option: '@' missing");
            };
            state.common.aux_files.push(path.into());
            let root = state.common.chroot.as_deref();
            let text = std::fs::read(bald_chroot::resolve(root, path.as_ref()))
                .map_err(|error| anyhow::anyhow!("could not open {path}: {error}"))?;
            state.common.aux_hash = state.common.aux_hash.rotate_left(5)
                ^ text.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, &byte| {
                    (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
                });
            state.pe.order = text
                .split(|&byte| byte == b'\n')
                .map(bald_args_pe_values::trim_order_record)
                .filter(|line| !line.is_empty())
                .map(bstr::BString::from)
                .collect();
        }
        "noimplib" => {
            no_value()?;
            pe.no_implib = true;
        }
        "errorlimit" => {
            let text = value.unwrap_or("");
            let Some(limit) = bald_args_spelling::numbers::llvm_signed(text, 10)
                .and_then(|n| i32::try_from(n).ok())
            else {
                bail!("/errorlimit: number expected, but got {text}");
            };
            state.diagnostics.error_limit = limit as usize;
            diagnostics.set_error_limit(limit as usize);
        }
        "time" => {
            no_value()?;
            state.common.stats = true;
        }
        "threads" => {
            let text = value.unwrap_or("");
            match bald_args_spelling::numbers::llvm_unsigned(text, 0)
                .and_then(|n| usize::try_from(n).ok())
            {
                Some(n) if n > 0 => state.common.threads = Some(n),
                _ => bail!("/threads: expected a positive integer, but got '{text}'"),
            }
        }
        "start-lib" => {
            no_value()?;
            if pending.in_lib {
                bail!("nested {arg}");
            }
            pending.in_lib = true;
            state.input.lazy_objects = true;
        }
        "end-lib" => {
            no_value()?;
            if !pending.in_lib {
                bail!("stray {arg}");
            }
            pending.in_lib = false;
            state.input.lazy_objects = false;
        }
        "aligncomm" => {
            let value = required()?;
            let valid = value.split_once(',').is_some_and(|(name, align)| {
                !name.is_empty() && bald_args_pe_values::number(align).is_ok()
            });
            if !valid {
                bail!("/aligncomm: invalid argument: {value}");
            }
            pe.directives.push(format!("/aligncomm:{value}"));
        }
        // lld-link parses the list but writes nothing for it.
        "debugtype" => {
            for kind in required()?.split(',').filter(|kind| !kind.is_empty()) {
                if !matches!(kind.to_ascii_lowercase().as_str(), "cv" | "pdata" | "fixup") {
                    diagnostics.warn(format_args!("/debugtype: unknown option '{kind}'"));
                }
            }
        }
        "pdbstripped" => {
            required()?;
            diagnostics.warn(format_args!(
                "ignoring /pdbstripped flag, it is not yet supported"
            ));
        }
        "nodbgdirmerge" => {
            no_value()?;
            pe.no_dbg_dir_merge = true;
        }
        "exclude-symbols" => pe.excluded_symbols.extend(
            required()?
                .split(',')
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
        ),
        "includeoptional" => pe.include_optional.push(required()?.to_owned()),
        "includeglob" => pe.include_glob.push(required()?.to_owned()),
        "discard-section" => pe.discard_sections.push(required()?.to_owned()),
        "winsysroot" => pending.win_sysroot = Some(required()?.to_owned()),
        "vctoolsdir" => pending.vc_tools_dir = Some(required()?.to_owned()),
        "vctoolsversion" => pending.vc_tools_version = Some(required()?.to_owned()),
        "winsdkdir" => pending.win_sdk_dir = Some(required()?.to_owned()),
        "winsdkversion" => pending.win_sdk_version = Some(required()?.to_owned()),
        "diasdkdir" => pending.dia_sdk_dir = Some(required()?.to_owned()),
        "reproduce" => state.common.reproduce = Some(PathBuf::from(required()?)),
        "linkrepro" => {
            state.common.reproduce = Some(PathBuf::from(required()?).join("repro.tar"));
            pending.link_repro = true;
        }
        "linkreprofullpathrsp" => pe.full_path_rsp = Some(PathBuf::from(required()?)),
        "build-id" => pe.build_id = flag()?,
        "lldltocache" => pe.lto_cache = Some(PathBuf::from(required()?)),
        // What LTO writes: objects to link (the default), or, with no
        // image, the optimized bitcode or the assembly.
        "lldemit" => {
            let kind = required()?;
            let tuning = &mut pe.lto_tuning;
            (tuning.emit_llvm, tuning.emit_asm) = match kind {
                "obj" => (false, false),
                "llvm" => (true, false),
                "asm" => (false, true),
                _ => bail!("/lldemit: unknown option: {kind}"),
            };
        }
        "vfsoverlay" => pe.vfs_overlay = Some(PathBuf::from(required()?)),
        "lldsavetemps" => bald_args_pe_compat::save_temps(value, pe)?,
        "dwodir" => pe.lto_tuning.dwo_dir = Some(PathBuf::from(required()?)),
        "stub" => pe.stub = Some(PathBuf::from(required()?)),
        // lld-link 23 writes this file only with /thinlto-index-only, which
        // Bald refuses; otherwise it only keeps a full-LTO object it then
        // links anyway.
        "lto-obj-path" => {
            required()?;
        }
        "pdbstream" => {
            let (name, file) = required()?.split_once('=').unwrap_or((required()?, ""));
            pe.pdb_streams.retain(|(existing, _)| existing != name);
            pe.pdb_streams.push((name.to_owned(), PathBuf::from(file)));
        }
        "print-symbol-order" => pe.print_symbol_order = Some(PathBuf::from(required()?)),
        "sectionlayout" => {
            let path = required()?;
            pe.section_layout = Some(PathBuf::from(path.strip_prefix('@').unwrap_or(path)));
        }
        "print-search-paths" => {
            no_value()?;
            pe.print_search_paths = true;
        }
        "lldltocachepolicy" => {
            let Some(policy) = value else {
                bail!("{arg} requires a value");
            };
            bald_args_pe_compat::cache_policy(policy)?;
            pe.lto_tuning.cache_policy = Some(policy.to_owned());
        }
        // Defaults, or effects that exist only for targets Bald never
        // produces; lld-link ignores these in the same links.
        "lto-pgo-warn-mismatch" | "inferasanlibs" if value_lower.as_deref() == Some("no") => {}
        "fat-lto-objects" => pe.fat_lto_objects = flag()?,
        "lto-pgo-warn-mismatch" => no_value()?,
        // ARM64X only: Bald links no ARM64X image, and lld-link ignores a
        // native module definition for every other target.
        "defarm64native" => {
            required()?;
        }
        "arm64xsameaddress" => {
            required()?;
            diagnostics.warn(format_args!("{arg}: is allowed only on EC targets"));
        }
        "inferasanlibs" => {
            no_value()?;
            diagnostics.warn(format_args!(
                "ignoring '/inferasanlibs', this flag is not supported"
            ));
        }
        "link" => {
            no_value()?;
            diagnostics.warn(format_args!(
                "ignoring /link, did you pass it multiple times?"
            ));
        }
        _ if bald_args_pe_compat::ignored(&lower, value) => {}
        _ if bald_args_pe_compat::UNSUPPORTED.contains(&lower.as_str()) => {
            bail!("option {} is not supported by bald", &arg[..1 + key.len()])
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn set_ex(pe: &mut bald_args_pe::PeArgs, bit: u32, on: bool) {
    if on {
        pe.ex_dll_characteristics |= bit;
    } else {
        pe.ex_dll_characteristics &= !bit;
    }
}
