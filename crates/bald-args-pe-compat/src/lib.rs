//! lld-link options that exist only for link.exe compatibility, which
//! lld-link 23 takes and does nothing with, the lld-link options Bald
//! recognises but refuses by name, and lld-link's `/OPT:` list.
use anyhow::{Result, ensure};
use bald_args_common::IcfArg;
use bald_args_pe::PeArgs;
use bald_args_state::ParseState;
use bald_error::implementation::message as msg;

/// Which settings a `/OPT:` list named, which decide lld-link's defaults
/// for the others.
#[derive(Default)]
pub struct OptNamed {
    pub reference: bool,
    pub icf: bool,
}

/// Take lld-link's `/OPT:a,b,...` (`options` is the list), as lld-link 23
/// reads it.
pub fn opt(options: &str, state: &mut ParseState<'_>) -> Result<OptNamed> {
    let mut named = OptNamed::default();
    for option in options.split(',') {
        let lower = option.to_ascii_lowercase();
        let number = |value: &str| value.bytes().all(|b| b.is_ascii_digit()) && !value.is_empty();
        match lower.as_str() {
            "ref" | "noref" => {
                state.elf_layout.gc_sections = lower == "ref";
                named.reference = true;
            }
            // lld-link reads ICF=N (link.exe's iteration count) as ICF.
            _ if lower == "icf" || lower.starts_with("icf=") => {
                state.common.icf = IcfArg::All;
                named.icf = true;
            }
            "safeicf" | "noicf" => {
                state.common.icf = if lower == "safeicf" {
                    IcfArg::Safe
                } else {
                    IcfArg::default()
                };
                named.icf = true;
            }
            // Bald merges no string tails, which only shrinks .rdata;
            // lld-link ignores LBR.
            "lldtailmerge" | "nolldtailmerge" | "lbr" | "nolbr" => {}
            _ if lower.starts_with("lldlto=") => {
                let level = &lower["lldlto=".len()..];
                ensure!(
                    matches!(level, "0" | "1" | "2" | "3"),
                    "/opt:lldlto: LTO optimization level must be 0, 1, 2 or 3"
                );
                let options = &mut state.common.llvm_options;
                options.retain(|option| !matches!(option.as_str(), "-O0" | "-O1" | "-O2" | "-O3"));
                options.push(format!("-O{level}"));
                state.elf_link.plugin_opts.push(format!("O{level}"));
            }
            _ if lower.starts_with("lldltocgo=") => {
                let level = &lower["lldltocgo=".len()..];
                ensure!(
                    matches!(level, "0" | "1" | "2" | "3"),
                    "/opt:lldltocgo: invalid codegen optimization level: {level}"
                );
                state.pe.lto_tuning.codegen_level = level.parse().ok();
            }
            // lld's thread-pool strategy: `all` is every hardware thread,
            // and 0 or nothing its default, the link's thread count.
            _ if lower.starts_with("lldltojobs=") => {
                state.pe.lto_tuning.jobs = jobs(&lower["lldltojobs=".len()..], "/opt:lldltojobs")?;
            }
            _ if lower.starts_with("lldltopartitions=") => {
                let count = &lower["lldltopartitions=".len()..];
                let partitions = (number(count))
                    .then(|| count.parse::<u32>().ok())
                    .flatten()
                    .filter(|count| *count != 0);
                let Some(partitions) = partitions else {
                    return Err(msg(format!(
                        "/opt:lldltopartitions: invalid partition count: {count}"
                    )));
                };
                state.pe.lto_tuning.partitions = Some(partitions as usize);
            }
            _ => {
                return Err(msg(format!(
                    "/OPT:{option} is not implemented for PE/COFF; supported values are REF, NOREF, \
                 ICF[=N], SAFEICF, NOICF, LLDLTO=N, LLDLTOCGO=N, LLDLTOJOBS=N, \
                 LLDLTOPARTITIONS=N, [NO]LLDTAILMERGE and [NO]LBR"
                )));
            }
        }
    }
    Ok(named)
}

/// An lld job count, as LLVM's get_threadpool_strategy reads it: `all` is
/// every hardware thread (`Some(0)`), and 0 or nothing the default.
fn jobs(text: &str, option: &str) -> Result<Option<usize>> {
    Ok(match text {
        "all" => Some(0),
        "" => None,
        _ => match text
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| text.parse::<u32>())
        {
            Some(Ok(0)) => None,
            Some(Ok(jobs)) => Some(jobs as usize),
            _ => return Err(msg(format!("{option}: invalid job count: {text}"))),
        },
    })
}

/// In a GNU-style link, ld.lld's LTO options, which reach Bald as the
/// LLVMgold `-plugin-opt=` spellings (`--thinlto-cache-dir=DIR` is
/// `cache-dir=DIR`), and which a PE link takes as ld.lld's MinGW driver
/// passes them to lld-link. Those for GCC's plugin (`gcc_plugin`) are
/// GCC's.
/// `-mllvm` options are among `plugin_opts` too, and are in `llvm_options`
/// already. The cache directory is taken only in a PE emulation
/// (`pe_emulation`): a cache directory marks the link as PE/COFF before any
/// input is read, and ld.lld's ELF driver reads `--thinlto-cache-dir` too.
pub fn mingw_lto(
    gcc_plugin: bool,
    pe_emulation: bool,
    plugin_opts: &[String],
    llvm_options: &[String],
    pe: &mut PeArgs,
) -> Result<()> {
    if gcc_plugin {
        return Ok(());
    }
    let mut from_mllvm = llvm_options.to_vec();
    let tuning = &mut pe.lto_tuning;
    for option in plugin_opts {
        if option.starts_with('-') {
            match from_mllvm.iter().position(|taken| taken == option) {
                Some(at) => _ = from_mllvm.remove(at),
                None => tuning.backend.push(option.clone()),
            }
        } else if let Some(level) = option
            .strip_prefix('O')
            .filter(|level| matches!(*level, "0" | "1" | "2" | "3"))
        {
            tuning.backend.push(format!("-O{level}"));
        } else if let Some(cpu) = option.strip_prefix("mcpu=") {
            tuning.backend.push(format!("-mcpu={cpu}"));
        } else if let Some(count) = option.strip_prefix("jobs=") {
            tuning.jobs = jobs(count, "--thinlto-jobs")?;
        } else if let Some(directory) = option.strip_prefix("cache-dir=") {
            if pe_emulation {
                pe.lto_cache = Some(directory.into());
            }
        } else if let Some(policy) = option.strip_prefix("cache-policy=") {
            cache_policy(policy)?;
            tuning.cache_policy = Some(policy.to_owned());
        } else if let Some(count) = option.strip_prefix("lto-partitions=") {
            tuning.partitions = count.parse().ok().filter(|count| *count != 0);
        } else if option == "emit-asm" {
            // ld.lld's MinGW driver passes `/lldemit:asm`. It has no
            // `--lto-emit-llvm`, which Bald takes as `/lldemit:llvm`.
            tuning.emit_asm = true;
        } else if option == "emit-llvm" {
            tuning.emit_llvm = true;
        } else if option == "disable-verify" {
            tuning.backend.push("-disable-llvm-verifier".into());
        }
    }
    Ok(())
}

/// ld.lld's MinGW driver options that are lld-link's under other names:
/// `--delayload=X` is `/delayload:X`, `--Xlink=X` passes `X` on. Returns
/// the lld-link options to take (none for `--guard-cf`, which waits for
/// the whole command line). One dash works too in a PE emulation
/// (`pe_gnu`).
pub fn mingw_option<'a>(
    arg: &'a str,
    pe_gnu: bool,
    mut next: impl FnMut() -> Option<&'a str>,
    pe: &mut PeArgs,
) -> Result<Option<Vec<String>>> {
    let Some(name) = arg
        .strip_prefix("--")
        .or_else(|| arg.strip_prefix('-').filter(|_| pe_gnu))
    else {
        return Ok(None);
    };
    let (name, joined) = name
        .split_once('=')
        .map_or((name, None), |(n, v)| (n, Some(v)));
    let guard = match (name, joined) {
        ("guard-cf", None) => Some((Some(true), None)),
        ("no-guard-cf", None) => Some((Some(false), None)),
        ("guard-longjmp", None) => Some((None, Some(true))),
        ("no-guard-longjmp", None) => Some((None, Some(false))),
        _ => None,
    };
    let lld_link = match name {
        _ if guard.is_some() => "",
        "delayload" => "delayload",
        "dependent-load-flag" => "dependentloadflag",
        "Xlink" => "",
        "functionpadmin" => "functionpadmin",
        _ => return Ok(None),
    };
    pe.gnu_pe_option.get_or_insert_with(|| format!("--{name}"));
    if let Some((cf, longjmp)) = guard {
        pe.mingw_guard.0 = cf.or(pe.mingw_guard.0);
        pe.mingw_guard.1 = longjmp.or(pe.mingw_guard.1);
        return Ok(Some(Vec::new()));
    }
    // `--functionpadmin` alone is the machine's default padding.
    let value = match joined {
        Some(value) => value,
        None if name == "functionpadmin" => return Ok(Some(vec!["/functionpadmin".into()])),
        None => match next() {
            Some(value) => value,
            None => return Err(msg(format!("--{name}: missing argument"))),
        },
    };
    Ok(Some(vec![if lld_link.is_empty() {
        // lld-link takes `-option` and `/option` alike.
        match value.strip_prefix('-') {
            Some(option) => format!("/{option}"),
            None => value.to_owned(),
        }
    } else {
        format!("/{lld_link}:{value}")
    }]))
}

/// What only the whole command line decides for ld.lld's MinGW options:
/// `--guard-cf` is lld-link's `/guard:cf,longjmp` unless
/// `--no-guard-longjmp` says `nolongjmp`; `--guard-longjmp` alone warns.
pub fn mingw_guard(pe: &mut PeArgs, warn: impl FnOnce(&str)) {
    match pe.mingw_guard {
        (Some(true), longjmp) => {
            pe.guard_cf = true;
            pe.guard_longjmp = longjmp.unwrap_or(true);
        }
        (_, Some(true)) => {
            warn("parameter --guard-longjmp only takes effect when used with --guard-cf")
        }
        _ => {}
    }
}

/// Check a ThinLTO cache pruning policy (`/lldltocachepolicy:`) as LLVM's
/// parseCachePruningPolicy reads it, so a bad one fails as in lld-link,
/// whether or not the link compiles bitcode.
pub fn cache_policy(policy: &str) -> Result<()> {
    if policy.is_empty() {
        return Ok(());
    }
    bald_lld_lto_options::cache_policy::check(policy.split(':'))
        .map_err(|error| msg(format!("/lldltocachepolicy: invalid cache policy: {error}")))
}

/// Whether lld-link 23 takes `/name` (`value` `None`) or `/name:value`, with
/// `name` in lower case, as a link.exe option it ignores. MSBuild passes
/// several of these on every link (`/ERRORREPORT:PROMPT`, `/TLBID:1`).
pub fn ignored(name: &str, value: Option<&str>) -> bool {
    match value {
        None => matches!(
            name,
            "ignoreidl"
                | "ltcg"
                | "assemblydebug"
                | "throwingnew"
                | "editandcontinue"
                | "fastfail"
                | "kernel"
                | "pdbcompress"
                | "emitpogophaseinfo"
                | "nocoffgrpinfo"
                | "noexp"
                | "novcfeature"
        ),
        Some(_) => matches!(
            name,
            "errorreport"
                | "idlout"
                | "ilk"
                | "ltcg"
                | "assemblydebug"
                | "ltcgout"
                | "maxilksize"
                | "tlbid"
                | "tlbout"
                | "guardsym"
        ),
    }
}

/// lld-link options Bald recognises but cannot honour.
pub fn unsupported(name: &str) -> bool {
    matches!(
        name,
        "thinlto-distributor"
            | "thinlto-distributor-arg"
            | "thinlto-remote-compiler"
            | "thinlto-remote-compiler-arg"
            | "thinlto-remote-compiler-prepend-arg"
    )
}

/// Distributed ThinLTO controls already implemented by the shared helper.
pub fn lto_option(name: &str, value: Option<&str>, pe: &mut PeArgs) -> Result<bool> {
    match name {
        "lto-sample-profile" | "lto-cs-profile-file" => {
            let value = value
                .filter(|value| !value.is_empty())
                .ok_or_else(|| msg(format!("/{name} requires a value")))?;
            let profile = pe.lto_tuning.profiles.get_or_insert_with(Default::default);
            if name == "lto-sample-profile" {
                profile.sample = Some(value.into());
            } else {
                profile.cs_profile = Some(value.into());
            }
        }
        "lto-cs-profile-generate" => {
            ensure!(value.is_none(), "unexpected value for /{name}");
            pe.lto_tuning
                .profiles
                .get_or_insert_with(Default::default)
                .generate_cs = true;
        }
        "lto-obj-path" => {
            let value = value
                .filter(|value| !value.is_empty())
                .ok_or_else(|| msg(format!("/{name} requires a value")))?;
            pe.lto_tuning
                .thin_lto
                .get_or_insert_with(Default::default)
                .native_object = Some(value.into());
        }
        "thinlto-index-only" => {
            let thin = pe.lto_tuning.thin_lto.get_or_insert_with(Default::default);
            thin.index_only = true;
            thin.linked_objects = value.filter(|value| !value.is_empty()).map(Into::into);
        }
        "thinlto-emit-imports-files" => {
            ensure!(value.is_none(), "unexpected value for /{name}");
            pe.lto_tuning
                .thin_lto
                .get_or_insert_with(Default::default)
                .emit_imports = true;
        }
        "thinlto-prefix-replace" | "thinlto-object-suffix-replace" => {
            let value = value
                .filter(|value| !value.is_empty())
                .ok_or_else(|| msg(format!("/{name} requires a value")))?;
            let count = value.split(';').count();
            ensure!(
                count == 2 || name == "thinlto-prefix-replace" && count == 3,
                "/{name} expects old;new{}",
                if name == "thinlto-prefix-replace" {
                    "[;native]"
                } else {
                    ""
                }
            );
            let thin = pe.lto_tuning.thin_lto.get_or_insert_with(Default::default);
            if name == "thinlto-prefix-replace" {
                thin.prefix_replace = Some(value.into());
            } else {
                thin.suffix_replace = Some(value.into());
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// lld-link selects one stage per occurrence, or every stage with the bare flag.
pub fn save_temps(value: Option<&str>, pe: &mut PeArgs) -> Result<()> {
    let temps = pe.lto_tuning.save_temps.get_or_insert_default();
    if let Some(stage) = value {
        ensure!(
            matches!(
                stage,
                "resolution"
                    | "preopt"
                    | "promote"
                    | "internalize"
                    | "import"
                    | "opt"
                    | "precodegen"
                    | "prelink"
                    | "combinedindex"
            ),
            "unknown /lldsavetemps value: {stage}"
        );
        if !temps.stages.iter().any(|value| value == stage) {
            temps.stages.push(stage.to_owned());
        }
    } else {
        temps.stages = vec![
            "resolution".to_owned(),
            "preopt".to_owned(),
            "promote".to_owned(),
            "internalize".to_owned(),
            "import".to_owned(),
            "opt".to_owned(),
            "precodegen".to_owned(),
            "prelink".to_owned(),
            "combinedindex".to_owned(),
        ];
    }
    Ok(())
}

/// Joined options whose empty argument is accepted by lld-link.
pub fn empty_joined(key: &str, state: &mut ParseState<'_>) -> bool {
    match key.to_ascii_lowercase().as_str() {
        "libpath" => state.input.lib_dirs.push(".".into()),
        "implib" => state.pe.out_implib = None,
        "pdbaltpath" => state.pe.pdb_alt_path = Some(String::new()),
        "pdbsourcepath" => state.pe.pdb_source_path = None,
        "manifestfile" => state.pe.manifest_file = None,
        "print-symbol-order" => state.pe.print_symbol_order = None,
        "lldltocache" => state.pe.lto_cache = None,
        "pdbpagesize" => state.pe.pdb_page_size = None,
        "linkrepro" => state.common.reproduce = None,
        "dwodir" => state.pe.lto_tuning.dwo_dir = None,
        "manifestuac" => state
            .pe
            .set_manifest_uac("")
            .expect("empty UAC resets defaults"),
        "defaultlib" | "natvis" | "ignore" | "wholearchive" | "manifestdependency"
        | "discard-section" | "exclude-symbols" | "includeoptional" | "includeglob"
        | "pdbstripped" | "lto-obj-path" | "pdbstream" | "defarm64native" | "wrap" => {}
        _ => return false,
    }
    true
}

pub fn incremental_ref_warning(state: &ParseState<'_>, explicit_ref: bool) -> bool {
    state.pe.lld_link
        && state.elf_link.incremental
        && if explicit_ref {
            state.elf_layout.gc_sections
        } else {
            !state.pe.debug_keep_sections
        }
}

/// Last-wins SDK path options use an empty joined value to cancel an earlier one.
pub fn joined_path(value: Option<&str>, arg: &str) -> Result<Option<String>> {
    let value = value.ok_or_else(|| msg(format!("{arg} requires a value")))?;
    Ok((!value.is_empty()).then(|| value.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::{cache_policy, ignored};

    #[test]
    fn cache_policies_read_as_llvm_reads_them() {
        for good in [
            "",
            "prune_interval=1h",
            "cache_size=10%:cache_size_bytes=40g:cache_size_files=100000",
            "prune_after=0x10s:cache_size_bytes=12",
        ] {
            cache_policy(good).unwrap();
        }
        for (bad, message) in [
            ("bogus=1", "Unknown key: 'bogus'"),
            ("cache_size=10", "'10' must be a percentage"),
            ("cache_size=101%", "must be between 0 and 100"),
            ("prune_interval=1d", "must end with one of"),
            ("prune_after=", "Duration must not be empty"),
            ("cache_size_files=x", "'x' not an integer"),
            (":cache_size=0%", "Unknown key: ''"),
            ("cache_size=0%:", "Unknown key: ''"),
        ] {
            let error = cache_policy(bad).unwrap_err().to_string();
            assert!(error.contains(message), "{bad}: {error}");
        }
    }

    #[test]
    fn link_exe_options_are_ignored_in_lld_link_forms_only() {
        assert!(ignored("errorreport", Some("prompt")));
        assert!(ignored("errorreport", Some("")));
        assert!(!ignored("errorreport", None));
        assert!(ignored("ltcg", None) && ignored("ltcg", Some("incremental")));
        assert!(ignored("noexp", None));
        assert!(!ignored("noexp", Some("x")));
        assert!(!ignored("nologo", None), "taken by the core options");
    }
}
